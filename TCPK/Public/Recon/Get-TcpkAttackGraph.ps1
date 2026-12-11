function Get-TcpkAttackGraph {
<#
.SYNOPSIS
    R13. Build an ATTACK-PATH GRAPH from the findings: attacker -> entry point -> primitive(s)
    -> goal (RCE / SYSTEM / credential theft / data access). Emits the reachable goals as
    findings plus a Mermaid diagram of the whole graph.

.DESCRIPTION
    Where Get-TcpkExploitChains raises a few fixed 2-3 step correlations, this reasons over the
    full finding set as a graph. Each finding is bucketed into a node category by RuleId --
    ENTRY points (attacker-reachable input: URI/file handlers, exposed pipe/RPC/COM, WebView2
    navigation, network, weak renderer), PRIMITIVES (code-exec sinks, writable privileged
    binaries or load dirs, impactful token privileges, unsigned update, weak isolation, auth
    bypass, exposed secrets, weak crypto, and GhostTree scanner EVASION), and GOALS. A goal is
    REACHABLE when any of its recipes (sets of categories) are all present; the graph draws
    attacker -> entry -> primitive -> goal for each satisfied recipe.

    DLL plants are not presence recipes. A phantom name and a writable directory are a chain
    only when that directory is on that importer's search path and the importer runs as
    someone else, so attackgraph.dll-plant-privileged-loader is raised only from: an
    import-table finding that recorded boundary=true (with loader-class deciding SYSTEM,
    service account or elevated); a writable-load-dir finding whose importer is the image of
    a process observed running as SYSTEM; or a runtime NAME NOT FOUND probe in a directory
    measured as user-writable (SYSTEM only when the same PID was observed running as SYSTEM).
    A probe in a user-writable directory by a process with no privileged token observed is
    attackgraph.dll-plant-writable-dir (code execution in that process, not an escalation);
    the user's own profile PATH sink counts only for a privileged process.
    The privileged-image and uiAccess joins match the image's own directory or the image file,
    never a writable ancestor directory.

    A writable privileged binary or load point (service or task image, ServiceDll, what a service
    wrapper starts, DLLs of task and service commands, of WMI and COM+, shipped DLLs, AppInit and
    AppCert DLLs, registry load points, uninstaller, JVM native path) is judged per finding, not
    by its RuleId. Host state that is not tied to the target (INFO, or attribution unproven or by
    name only) reaches no goal. A check that measures the privilege boundary has to have written
    boundary=true, and its loader-class then decides between SYSTEM, a service account and an
    elevated process, the same way as for a DLL plant. A registration of the application's own
    DLL is not a writable file and reaches nothing. Where the search of the loader itself was not
    established (start and working directories, the PATH of a service, shim databases), only a
    Confirmed finding counts and an Inferred one is listed as not judged.

    Invoke-TcpkAudit returns one row for several findings of one rule, which does not say who
    loads each file. On the pipeline such a row of service findings counts as a service account
    and others count for nothing, so use -OutDir for the result of an audit: it reads every
    finding from the audit folder, as the GUI and the agent do. Findings that record too little
    for a goal are listed in the output text, one NOT JUDGED line per rule.

    Output: one attackgraph.reachable-goal finding per reachable goal (at the goal's severity,
    Confidence Inferred -- a correlation to confirm), and one attackgraph.render INFO carrying
    a Mermaid flowchart of the graph. Reads no file except the two findings files in -OutDir, and
    runs nothing.

.PARAMETER Findings
    The audit findings ([TcpkFinding]).

.PARAMETER OutDir
    The output folder of an audit (Invoke-TcpkAudit -OutDir). Reads findings.json, and
    findings-full.json for the findings behind an aggregated row.

.EXAMPLE
    Get-TcpkAttackGraph -OutDir .\out\App

.EXAMPLE
    Invoke-TcpkIdorProbe @probe | Get-TcpkAttackGraph

.OUTPUTS
    [TcpkFinding] -- attackgraph.* findings.
#>
    [CmdletBinding(DefaultParameterSetName = 'Findings')]
    param(
        [Parameter(Mandatory, ValueFromPipeline, ParameterSetName = 'Findings')][TcpkFinding[]]$Findings,
        [Parameter(Mandatory, ParameterSetName = 'Folder')][string]$OutDir
    )

    begin { $all = New-Object 'System.Collections.Generic.List[object]' }
    process { foreach ($f in $Findings) { if ($f) { $all.Add($f) } } }
    end {
        $fromFolder = ($PSCmdlet.ParameterSetName -eq 'Folder')
        if ($fromFolder) {
            if (-not (Test-Path -LiteralPath (Join-Path $OutDir 'findings.json') -PathType Leaf)) { throw "No findings.json in '$OutDir'. Give the output folder of an audit (Invoke-TcpkAudit -OutDir)." }
            $raw = @(Read-TcpkGraphFindingRows -OutDir $OutDir)
            foreach ($f in @(ConvertTo-TcpkFindingObject -Raw $raw)) { $all.Add($f) }
            # An unreadable file reads as no rows, which must not look like a clean audit.
            if (-not $raw.Count) { Write-Warning "Get-TcpkAttackGraph: no finding could be read from findings.json in '$OutDir'." }
            if ($all.Count -lt $raw.Count) { Write-Warning "Get-TcpkAttackGraph: $($raw.Count - $all.Count) of $($raw.Count) row(s) in '$OutDir' could not be read and are not in the graph." }
        }

        # node categories: role (entry|prim|evasion), a RuleId regex, a display label. NoInfo: an
        # INFO record of these rules says that nothing was found or done. Via: how the attacker
        # reaches a primitive that needs no entry point (default: local).
        $cats = @(
            @{ Id = 'entry.protocol'; Role = 'entry'; Label = 'URI / file-type handler'; Rx = '^(msix\.protocol-handler|protocol-handler|protocol\.|msix\.file-type-association|deeplink)' }
            @{ Id = 'entry.web'; Role = 'entry'; Label = 'WebView2 loads external content'; Rx = '^webview2\.(nav-target|virtual-host-mapping|resource-request-filter)' }
            @{ Id = 'entry.renderer'; Role = 'entry'; Label = 'Weak renderer isolation'; Rx = '^electron\.(nodeIntegration|contextIsolation|insecure-default|webviewTag|bridge-exposes)' }
            @{ Id = 'entry.ipc'; Role = 'entry'; Label = 'Locally reachable IPC'; Rx = '^(pipe\.exists|pipe-dacl\.weak|rpc\.(server-interface|local-endpoint)|com\.(instantiable|method-surface))' }
            @{ Id = 'entry.network'; Role = 'entry'; Label = 'Network / backend reachable'; Rx = '^(intercept\.(endpoint-confirmed|cleartext)|pcap\.(cleartext-http|http-basic-cleartext|weak-tls)|endpoints\.|backend\.|tls\.)' }
            @{ Id = 'prim.codeexec'; Role = 'prim'; NoInfo = $true; Label = 'Code-execution sink'; Rx = '^(callsites\.(command-execution|xaml-objectdataprovider-rce|path-traversal-build)|deser\.|reflection\.dynamic-load|electron\.ipc-handler-sink|protocol\.sink-reachable|api-trace\.(command-exec|process-launch))' }
            # Not a presence category: a RuleId here only makes the finding a candidate, and
            # $privbinClass below decides from the finding itself. appinit.app-registers-dll and
            # loadpoint.app-registered are left out: they say that the application registers a
            # DLL, not that anybody can write it.
            @{ Id = 'prim.privbin'; Role = 'prim'; Label = 'Writable privileged binary / load point'; Rx = '^(wv2\.(fixed-version-writable|runtime-redirect-plantable)|dllsearch\.(openssl-conf|python-path)-plantable|dllload\.(managed-path-plantable|plugin-dir-plantable)|dllsearch\.loadlibrary-plantable|msi\.repair-(elevated-writable-binary|workdir-plant|source-writable)|pinvoke\.dynamic-load-path-writable|service\.(writable-binary|weak-dacl|unquoted-path|dllarg-plantable|wrapper-config-writable|env-path-plant|startdir-plant)|scheduled-task\.(user-writable|dll-target-plantable)|comhost\.(wmi-provider|complus)-plantable|dllsearch\.(bundled-replaceable|cwd-plant)|servicedll\.(writable|key-writable|missing-plantable)|appinit\.dll-writable|appcert\.configured|loadpoint\.(writable|value-target-writable|key-writable|winsock-provider-writable|amsi-provider-writable|network-provider-writable|perf-library-writable|gp-cse-writable)|shim\.(sdb-writable|injectdll-plantable)|comhijack\.(key-writable|server-writable|server-missing-plantable|managed-assembly-plantable|(treatas|progid)-server-plantable)|com\.appid\.elevated-(server-plantable|key-writable)|dotnethost\.(profiler-plantable|startup-hook-plantable|runtime-root-plantable|runtimeconfig-writable|deps-writable|probing-path-writable)|appdomain\.(config-plantable|config-writable|manager-configured)|dllredirect\.dotlocal-plantable|loaded\.non-system-path|(servicebin|taskbin)\.user-writable|installer\.uninstall-(image|dll)-writable|jni\.(library-path-(writable|creatable)|agent-plantable|manifest-classpath-(writable|plantable)|loadlibrary-path-plant|jvm-plantable)|pwsh\.module-(path-plant|file-replaceable))$' }
            @{ Id = 'prim.loaddir'; Role = 'prim'; NoInfo = $true; Label = 'Writable load / trust dir'; Rx = '^(wv2\.(fixed-version-writable|runtime-redirect-plantable)|dllsearch\.(openssl-conf|python-path)-plantable|dllload\.(managed-path-plantable|plugin-dir-plantable)|acl\.(programdata-user-writable|user-writable)|install-dir\.user-writable|path\.writable|comhijack\.(server-writable|server-missing-plantable|managed-assembly-plantable|(treatas|progid)-server-plantable)|jni\.(library-path-writable|manifest-classpath-writable))' }
            # dll-search.* is NOT a writable-directory rule: those are NAME NOT FOUND probes and
            # trace skip records. Matching them here made a probe count as its own writable
            # directory and let a skip record satisfy the privileged-image join.
            # A hijack needs BOTH halves: a name the loader will look for and fail to find,
            # AND somewhere writable on its search path. TCPK reported the two separately and
            # never joined them, so the finding set contained a local privilege escalation that
            # nothing in the report ever said out loud. This is the class behind the publicly
            # disclosed phantom-DLL hijack reports: a phantom DLL resolved via a user-writable
            # PATH entry such as %LOCALAPPDATA%\Microsoft\WindowsApps.
            @{ Id = 'prim.hijackname'; Role = 'prim'; Label = 'Unresolved load name (phantom DLL / side-load)'; Rx = '^(pinvoke\.(bare-name|dynamic-load-bare-name)$|pe-imports\.phantom|dllsearch\.phantom-dll|dllsearch\.delayload-phantom|dllsearch\.sideload-candidate|dll-search\.name-not-found|jni\.load-path-unevaluated)' }
            @{ Id = 'prim.priv'; Role = 'prim'; Label = 'Impactful token privilege'; Rx = '^(process\.impactful-privileges|process\.running-as-system)' }
            @{ Id = 'prim.unsigned'; Role = 'prim'; Label = 'Unsigned / tamperable code accepted'; Rx = '^(update\.no-signature-verification|fuses\.asar-integrity-disabled|electron\.(updater-sig-bypass|update-http))' }
            @{ Id = 'prim.isolation'; Role = 'prim'; Label = 'Native<->web bridge exposed'; Rx = '^(webview2\.(add-host-object|are-host-objects-allowed|web-message-handler|script-injection)|electron\.(cert-validation-bypass|bridge-exposes))' }
            @{ Id = 'prim.authbypass'; Role = 'prim'; NoInfo = $true; Label = 'Auth / authorization bypass'; Rx = '^(authflags|guiunlock|flagflip|jwt\.[a-z0-9-]*-accepted|jwt\.(alg-none-issued|weak-secret)|replay\.missing-authz|idor\.horizontal)' }
            # One user's credential returned another user's object: the goal itself, and the proof
            # that the backend can be reached.
            @{ Id = 'prim.idor'; Role = 'prim'; Via = 'network'; Label = "Another user's object read (IDOR)"; Rx = '^idor\.horizontal$' }
            @{ Id = 'prim.secret'; Role = 'prim'; Label = 'Exposed secret / key'; Rx = '^(jwt\.(embedded-token|weak-secret)|entropy\.|dpapi\.|browser\.master-key-recovered|token-cache\.|credman\.|exploit\.secret-recovered|api-trace\.(plaintext-secret-write|registry-secret-write))' }
            @{ Id = 'prim.evasion'; Role = 'evasion'; Label = 'GhostTree scanner evasion'; Rx = '^reparse\.recursive-junction' }
        )

        # The folder checks grade a writable item by what it holds and who uses it: LOW is a data
        # file or a directory without code, INFO a directory with the permissions Windows gives it.
        # Neither is a place a program loads from. Older audits gave these rules HIGH or MEDIUM always.
        # The WebView2, OpenSSL and managed load rules are LOW when only the user who plants runs it.
        $lowAclRow = {
            param($f)
            ("$($f.RuleId)" -match '^(install-dir\.user-writable|acl\.(user-writable|programdata-user-writable)|wv2\.(fixed-version-writable|runtime-redirect-plantable)|dllsearch\.openssl-conf-plantable|dllload\.(managed-path-plantable|plugin-dir-plantable))$' -and @('INFO', 'LOW') -contains "$($f.Severity)")
        }
        # which categories are present (>=1 finding, ignoring LIKELY-FP demotions)
        $present = @{}
        foreach ($cat in $cats) {
            if ($cat.Id -eq 'prim.privbin') { continue }
            foreach ($f in $all) {
                if ("$($f.Confidence)" -match 'Likely-FP') { continue }
                if ($cat.NoInfo -and "$($f.Severity)" -eq 'INFO') { continue }
                if ($cat.Id -eq 'prim.loaddir' -and (& $lowAclRow $f)) { continue }
                if ("$($f.RuleId)" -match $cat.Rx) { $present[$cat.Id] = $f; break }
            }
        }
        $catById = @{}; foreach ($c in $cats) { $catById[$c.Id] = $c }
        $catById['prim.privbin.svcacct'] = @{ Role = 'prim'; Label = 'Writable binary / load point of a service account' }
        $catById['prim.privbin.elevated'] = @{ Role = 'prim'; Label = 'Writable binary / load point of an elevated process' }

        # What code in a process of each loader-class reaches. Used by the DLL plants and by the
        # writable privileged binaries; Node is the prim.privbin node of that class.
        $loaderGoal = @{
            'system'          = @{ Goal = 'goal.system'; Label = 'Local privilege escalation to SYSTEM'; Sev = 'CRITICAL'; Node = 'prim.privbin'
                                   Text = 'The plant runs as LocalSystem, which is local privilege escalation.' }
            'service-account' = @{ Goal = 'goal.svcacct'; Label = 'Local privilege escalation to a service account'; Sev = 'HIGH'; Node = 'prim.privbin.svcacct'
                                   Text = 'The plant runs as a service account, a different principal from the standard user.' }
            'elevated'        = @{ Goal = 'goal.elevated'; Label = 'Code execution in an elevated process'; Sev = 'HIGH'; Node = 'prim.privbin.elevated'
                                   Text = "It runs with an administrator's token when an administrator runs it (elevated for an elevation manifest or a highest-run-level task; the loader tag says which), so the plant runs as that administrator; it needs an administrator to start the application or log on." }
        }

        # goals: recipes are category-id sets; a goal is reachable if ANY recipe is fully present
        $goals = @(
            @{ Id = 'goal.rce'; Label = 'Code execution in the app'; Sev = 'CRITICAL'; Cwe = @('CWE-94'); Recipes = @(
                    @('entry.protocol', 'prim.codeexec'), @('entry.web', 'prim.codeexec'), @('entry.renderer', 'prim.codeexec'),
                    @('entry.network', 'prim.codeexec'), @('entry.ipc', 'prim.codeexec'),
                    @('prim.loaddir', 'prim.unsigned'), @('prim.loaddir', 'prim.evasion'), @('prim.isolation', 'prim.codeexec')
                    # No prim.hijackname recipe. A phantom name and a writable directory are
                    # only a chain when the loader searches THAT directory for THAT name, which
                    # co-presence cannot tell. The DLL joins below are relational instead.
                ) }
            @{ Id = 'goal.system'; Label = $loaderGoal['system'].Label; Sev = $loaderGoal['system'].Sev; Cwe = @('CWE-269'); Recipes = @(
                    @('prim.privbin'), @('prim.priv', 'prim.codeexec'), @('prim.priv', 'entry.ipc'), @('prim.privbin', 'prim.priv')

                    # NOT a presence recipe: @('prim.hijackname', 'prim.loaddir', 'prim.priv').
                    # It claimed SYSTEM from a phantom DLL in a per-user exe, a writable folder
                    # somewhere else and an unrelated SYSTEM process. The DLL joins below require
                    # the privileged process to be the importer and the plant location to be on
                    # that importer's own search path.
                    #
                    # NOT a presence recipe either: @('prim.priv', 'prim.loaddir') must not be
                    # added here, because the recipe engine only checks co-presence and
                    # would flood CRITICAL on any service plus an unrelated writable
                    # ProgramData folder. The sound version of this join is done RELATIONALLY
                    # above (attackgraph.privileged-writable-image), gated on path
                    # equality: it fires only when the privileged image's own directory, or
                    # the image file, is user-writable.
                ) }
            # A goal with one recipe needs the leading comma: @(@('a', 'b')) is the flat list
            # 'a', 'b', which the loop below reads as two recipes of one category each.
            @{ Id = 'goal.svcacct'; Label = $loaderGoal['service-account'].Label; Sev = $loaderGoal['service-account'].Sev; Cwe = @('CWE-269'); Recipes = @(, @('prim.privbin.svcacct')) }
            @{ Id = 'goal.elevated'; Label = $loaderGoal['elevated'].Label; Sev = $loaderGoal['elevated'].Sev; Cwe = @('CWE-269'); Recipes = @(, @('prim.privbin.elevated')) }
            @{ Id = 'goal.credtheft'; Label = 'Credential / session theft'; Sev = 'HIGH'; Cwe = @('CWE-522'); Recipes = @(
                    @('prim.secret', 'entry.network'), @('prim.authbypass', 'entry.network')
                ) }
            @{ Id = 'goal.data'; Label = "Access another user's data"; Sev = 'HIGH'; Cwe = @('CWE-639'); Recipes = @(
                    @('prim.authbypass', 'entry.network'), @('prim.idor')
                ) }
        )

        $edges = New-Object System.Collections.Generic.List[string]
        $edgeSet = New-Object 'System.Collections.Generic.HashSet[string]'
        $nodes = @{}
        function _nid([string]$id) { 'n_' + ($id -replace '[^A-Za-z0-9]', '_') }
        $addEdge = {
            param($from, $to, $dashed, $label)
            $key = "$from>$to"
            if (-not $edgeSet.Add($key)) { return }
            $arrow = if ($dashed) { '-.->|' + $label + '|' } elseif ($label) { '-->|' + $label + '|' } else { '-->' }
            $edges.Add("  $(_nid $from) $arrow $(_nid $to)")
        }

        $out = New-Object System.Collections.Generic.List[object]
        $anyGoal = $false

        # RELATIONAL JOIN (not a presence recipe): a privileged process whose IMAGE lives in a
        # user-writable directory, or whose image file is itself user-writable. This is the
        # sound half of the arbitrary-file-write / privileged-writer class. The presence
        # recipes deliberately omit prim.priv + prim.loaddir (see the comment on goal.system)
        # because co-presence is not a chain: a SYSTEM service and a writable ProgramData
        # folder it never loads from would flood CRITICAL. Here the link is PROVEN by path
        # equality: the writable directory IS the image directory, which for a separate
        # ProgramData directory is false and correctly does not match. The privileged finding
        # carries its image path in Subject (Test-TcpkProcessToken).
        $privRx = $catById['prim.priv'].Rx
        $ddRx   = $catById['prim.loaddir'].Rx
        function _normDir([string]$p) {
            if (-not $p) { return '' }
            try { $f = [IO.Path]::GetFullPath($p) } catch { return '' }
            # Normalise separators and strip a trailing one so 'C:\A\' and 'C:\A' compare equal.
            return ($f -replace '/', '\').TrimEnd('\').ToLowerInvariant()
        }
        function _parentOf([string]$p) {
            # Parent by the last \ or /, so a Windows path in a finding splits the same way on
            # any host ([IO.Path]::GetDirectoryName does not split on \ off Windows).
            if (-not $p) { return '' }
            $i = [Math]::Max($p.LastIndexOf('\'), $p.LastIndexOf('/'))
            if ($i -le 0) { return '' }
            $r = $p.Substring(0, $i)
            # 'C:\svc.exe' -> 'C:\', not 'C:' (which GetFullPath reads as the drive's current dir)
            if ($r.Length -eq 2 -and $r[1] -eq ':') { $r = $r + '\' }
            return $r
        }
        $evTok = {
            param([string]$ev, [string]$name)
            $m = [regex]::Match($ev, '(?:^|[;|]\s*)' + [regex]::Escape($name) + '=([^;|]*)')
            if ($m.Success) { return $m.Groups[1].Value.Trim() }
            return ''
        }
        # The boundary a check measured and wrote as boundary=true, as @{ Class; Loader; Where },
        # or $null. Where is the vendor's own directory first; a host PATH directory only when
        # that is what made the plant possible. plant-blocked= says that the process does not load
        # the planted file, whoever can write it. Never call it on an aggregated row (below).
        $boundaryOf = {
            param($f)
            $ev = "$($f.Evidence)"
            if ((& $evTok $ev 'boundary') -ne 'true' -or (& $evTok $ev 'plant-blocked')) { return $null }
            $where = & $evTok $ev 'plant-dir'
            if (-not $where) { $where = & $evTok $ev 'path-plant' }
            return @{ Class = (& $evTok $ev 'loader-class'); Loader = (& $evTok $ev 'loader'); Where = $where }
        }
        # An aggregated row stands for several findings of one rule, severity and confidence. Its
        # Evidence is a list of locations ('N affected: ...') or samples from several members
        # ('... | ...  [N affected: ...]'), so the first boundary=, loader-class= and plant-dir=
        # in it can be missing or come from different findings. Read-TcpkGraphFindingRows expands
        # such a row into its members from findings-full.json when the audit wrote one. A row
        # that still arrives here is not read for tokens; the output names it.
        $isFolded = {
            param($f)
            return (@($f.Affected).Count -gt 1 -or "$($f.Evidence)" -match '(?:^|\[)\d+ affected: ')
        }
        # What the graph could not judge: one NOT JUDGED line per key in the output text. Never a
        # silent "no path" for a finding that records less than a goal needs.
        $open = [ordered]@{}
        $noteOpen = {
            param([string]$key, [string]$item)
            if (-not $open.Contains($key)) { $open[$key] = New-Object 'System.Collections.Generic.List[string]' }
            if (-not $open[$key].Contains($item)) { $open[$key].Add($item) }
            Write-Verbose "Get-TcpkAttackGraph: not judged ($key): $item"
        }
        # What a writable-path finding says a standard user can write, as @{ Dir; File }:
        #   Dir   a directory a standard user can add a file to
        #   File  a single file a standard user can overwrite (its directory is NOT writable)
        # Rule-aware, because the File field means different things per rule:
        #   path.writable-entry                                  File is the directory
        #   acl.programdata-user-writable                        File is the directory, unless
        #                                                        item=files (files overwritable only)
        #   install-dir.user-writable, acl.user-writable         item=dir|item=file says which;
        #                                                        older output without the token:
        #                                                        a name with an extension is a file
        #   jni.library-path-writable                            the directory is in the Evidence
        #   jni.manifest-classpath-writable                      the dir or JAR is in the Evidence
        #   comhijack.*                                          a COM registration (server image or
        #                                                        audit root), not a writable directory
        $wDirOf = {
            param($f)
            $raw = "$($f.File)"
            $r = "$($f.RuleId)"
            $ev = "$($f.Evidence)"
            $res = @{ Dir = ''; File = '' }
            if ($r -eq 'path.writable-entry') { $res.Dir = _normDir $raw; return $res }
            if ($r -eq 'acl.programdata-user-writable') {
                # item=files: files in it are overwritable, but no new file can be added and no
                # particular file is named, so it is neither a Dir nor a File here.
                if ((& $evTok $ev 'item') -ne 'files') { $res.Dir = _normDir $raw }
                return $res
            }
            if ($r -eq 'install-dir.user-writable' -or $r -eq 'acl.user-writable') {
                $it = & $evTok $ev 'item'
                $isFile = ($it -eq 'file')
                if (-not $it) { try { $isFile = [IO.Path]::HasExtension($raw) } catch { $isFile = $false } }
                if ($isFile) { $res.File = _normDir $raw } else { $res.Dir = _normDir $raw }
                return $res
            }
            if ($r -eq 'jni.library-path-writable') {
                $m = [regex]::Match($ev, 'resolves to (.+?); grants:')
                if ($m.Success) { $res.Dir = _normDir $m.Groups[1].Value }
                return $res
            }
            if ($r -eq 'jni.manifest-classpath-writable') {
                $m = [regex]::Match($ev, 'resolves to (.+?) \((dir|file)\);')
                if ($m.Success) {
                    if ($m.Groups[2].Value -eq 'file') { $res.File = _normDir $m.Groups[1].Value } else { $res.Dir = _normDir $m.Groups[1].Value }
                }
                return $res
            }
            return $res
        }
        $privFindings = @($all | Where-Object {
            "$($_.Confidence)" -notmatch 'Likely-FP' -and "$($_.RuleId)" -match $privRx -and "$($_.Subject)"
        })
        $ddFindings = @($all | Where-Object {
            "$($_.Confidence)" -notmatch 'Likely-FP' -and "$($_.RuleId)" -match $ddRx -and "$($_.Severity)" -ne 'INFO' -and -not (& $lowAclRow $_)
        })
        $pwSeen = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($pf in $privFindings) {
            $imgDir = _normDir (_parentOf "$($pf.Subject)")
            if (-not $imgDir) { continue }
            $imgPath = _normDir "$($pf.Subject)"
            foreach ($df in $ddFindings) {
                # Sound only when the standard user can write the image's OWN directory (plant
                # beside it: the application directory is searched first) or the image file
                # itself. A writable ancestor is not enough: the ACL walks report every
                # writable subdirectory on its own, so an ancestor match adds only
                # subdirectories measured as not writable.
                $w = & $wDirOf $df
                $wDir = ''
                if ($w.Dir -and $w.Dir -eq $imgDir) { $wDir = $w.Dir }
                elseif ($w.File -and $imgPath -and $w.File -eq $imgPath) { $wDir = $w.File }
                if (-not $wDir) { continue }
                $key = "$imgDir|$wDir"
                if (-not $pwSeen.Add($key)) { continue }
                $anyGoal = $true
                $nodes['ATTACKER']  = @{ Shape = 'stadium'; Label = 'Attacker' }
                $nodes['prim.priv'] = @{ Shape = 'rect'; Label = $catById['prim.priv'].Label }
                $nodes['prim.loaddir'] = @{ Shape = 'rect'; Label = $catById['prim.loaddir'].Label }
                $nodes['goal.system']  = @{ Shape = 'hex'; Label = 'Local privilege escalation to SYSTEM' }
                & $addEdge 'ATTACKER' 'prim.loaddir' $false 'local'
                & $addEdge 'prim.loaddir' 'prim.priv' $false 'plant'
                & $addEdge 'prim.priv' 'goal.system' $false $null
                $out.Add((New-TcpkFinding -Module 'chain' -RuleId 'attackgraph.privileged-writable-image' -Severity 'CRITICAL' `
                        -Confidence 'Inferred' -Cwe @('CWE-269','CWE-732') `
                        -Title "Privileged process runs from a user-writable directory: $($pf.Title)" `
                        -File $pf.Subject `
                        -Evidence ("image=$($pf.Subject); user-writable=$($df.File) [$($df.RuleId)]") `
                        -Description ("A process running as SYSTEM runs '$($pf.Subject)', and '$wDir' is writable by a " +
                            "standard user ($($df.RuleId)): either the image's own directory, which the loader searches " +
                            "first for the DLLs the process imports by name, or the image file itself. Planting or " +
                            "replacing a file there runs as SYSTEM, which is local privilege escalation. The link is " +
                            "proven by path equality, not co-presence. Confirm which file the process loads from that " +
                            "directory and that the ACL grant is reachable by a non-admin.")))
            }
        }

        # WRITABLE PRIVILEGED BINARIES AND LOAD POINTS (prim.privbin). One such finding is enough
        # for a goal, so what it says is read, not only its RuleId. The same RuleId is used for an
        # INFO record of somebody else's service, for a disabled one and for a real escalation.
        #
        # The checks that measure the boundary write boundary=true and loader-class, and both are
        # required. Some rules do not write them, or not in every audit. What those establish:
        #   service.weak-dacl            control of the service object: its holder can take the right
        #                                to change program, account and start type, so SYSTEM
        #                                whatever the account is today
        #   loadpoint.writable           in an audit saved before it wrote loader-class: loaded-by=
        #                                names the host process. Only the credential provider and
        #                                print families run as SYSTEM; for the others (Explorer,
        #                                netsh, WER) no other identity was measured
        #   service.unquoted-path        only that the path is unquoted. Somebody has to be able to
        #                                create a file at a prefix, so it counts together with a
        #                                measured user-writable directory that holds one
        #   service.writable-binary      with start= in the evidence the account and the start type
        #                                were read, and it is judged by its boundary like the others.
        #                                Without (start=unknown, an aggregated row, an audit saved
        #                                before the check read them) no goal: a disabled service does
        #                                not start until an administrator enables it. For every other
        #                                service servicebin.user-writable measures the same image with
        #                                its account, and that finding gives the goal
        #   scheduled-task.user-writable no goal. Task Scheduler keeps a hash of the task file in the
        #                                registry (Schedule\TaskCache) and refuses a file that does
        #                                not match (SCHED_E_INVALID_TASK_HASH), so write access to
        #                                the file alone, which is all the check reads, runs nothing
        #
        # $leadRules write boundary=true for an Inferred finding too: who can write the place and who
        # runs the program were measured, that the loader takes the file from there was not. Such a
        # finding gives no goal and is named in the output. A Confirmed one counts.
        $leadRules = @('service.env-path-plant', 'service.startdir-plant', 'dllsearch.cwd-plant', 'shim.sdb-writable', 'shim.injectdll-plantable', 'dllsearch.loadlibrary-plantable', 'msi.repair-source-writable', 'jni.loadlibrary-path-plant', 'jni.jvm-plantable')
        $binImages = @($all | Where-Object {
            "$($_.Confidence)" -notmatch 'Likely-FP' -and "$($_.RuleId)" -eq 'servicebin.user-writable' -and -not (& $isFolded $_) -and (& $boundaryOf $_)
        } | ForEach-Object { ',' + (& $evTok "$($_.Evidence)" 'image').ToLowerInvariant() + ',' })
        # A DLL that exists is replaced by writing it, or through its directory; a right to add
        # files beside it is not enough. A missing one only has to be created. The check measures
        # this and writes it as how=; the grants are read only for audits saved before it did.
        $loadPointReplaceable = {
            param([string]$ev)
            $how = & $evTok $ev 'how'
            if ($how) { return ($how -eq 'replace' -or $how -eq 'create') }
            $file = [regex]::Match($ev, 'file-grants=\[(.*)\]; dir-grants=').Groups[1].Value
            $dir = [regex]::Match($ev, 'dir-grants=\[(.*)\]; loaded-by=').Groups[1].Value
            $own = 'WriteDac|WriteOwner|GenericAll'
            if ($dir -match $own) { return $true }
            $add = ($dir -match 'WriteData|GenericWrite')
            if ((& $evTok $ev 'dll-present') -ne 'True') { return $add }
            if ($file -match "WriteData|GenericWrite|$own") { return $true }
            return ($add -and ($dir -match 'DeleteSubdirectoriesAndFiles' -or $file -match 'Delete'))
        }
        # The prefixes of an unquoted command line that Windows tries before the image, as
        # @{ Image; Prefixes = @{ Prefix; Dir }[] }: every one that ends at a space. $null when the
        # image cannot be told from its arguments.
        $unquotedPrefixes = {
            param([string]$cmd)
            $m = [regex]::Match($cmd, '^\s*([A-Za-z]:\\.*?\.exe)(?=\s|$)', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
            if (-not $m.Success) { return $null }
            $img = $m.Groups[1].Value
            $list = New-Object 'System.Collections.Generic.List[object]'
            for ($i = $img.IndexOf(' '); $i -ge 0; $i = $img.IndexOf(' ', $i + 1)) {
                $list.Add(@{ Prefix = $img.Substring(0, $i); Dir = (_parentOf $img.Substring(0, $i)) })
            }
            return @{ Image = $img; Prefixes = $list.ToArray() }
        }
        # @{ Class; How } of a candidate: the loader-class it reaches and, for the output, what that
        # rests on. $null when it reaches nothing.
        $privbinClass = {
            param($f)
            # A detector sets INFO when the object is not the target's. The basis is checked as
            # well because it does not survive findings.json, while the severity does.
            if ("$($f.Severity)" -eq 'INFO') { return $null }
            if (@('unproven', 'name-match-only') -contains "$($f.AttributionBasis)") { return $null }
            $r = "$($f.RuleId)"
            $ev = "$($f.Evidence)"
            # These three read the same from an aggregated row.
            $objects = @("$($f.File)")
            if (@($f.Affected).Count -gt 1) { $objects = @($f.Affected) }
            if ($r -eq 'service.weak-dacl') { return @{ Class = 'system'; How = 'the service can be reconfigured' } }
            if ($r -eq 'service.writable-binary' -and ((& $isFolded $f) -or @('', 'unknown') -contains (& $evTok $ev 'start'))) {
                foreach ($i in $objects) {
                    $k = ',' + "$i".Replace('/', '\').ToLowerInvariant() + ','
                    if (@($binImages | Where-Object { $_.Contains($k) }).Count -eq 0) { & $noteOpen $r "$i" }
                }
                return $null
            }
            if ($r -eq 'scheduled-task.user-writable') {
                foreach ($i in $objects) { & $noteOpen $r "$i" }
                return $null
            }
            if (& $isFolded $f) {
                & $noteOpen 'aggregated' $r
                # Members share severity and confidence. Test-TcpkServiceDll and
                # Test-TcpkServiceBinaryAcl grade HIGH and Confirmed only what crosses to
                # LocalSystem or a service account, so that much holds for each member.
                if ($r -match '^(servicedll|servicebin)\.' -and "$($f.Severity)" -eq 'HIGH' -and "$($f.Confidence)" -like 'Confirmed*') {
                    return @{ Class = 'service-account'; How = 'aggregated row: each is a service account or LocalSystem' }
                }
                return $null
            }
            # With loader-class in the evidence the check graded the entry itself: a DLL that the
            # spooler or LogonUI does not load at present has the same host process, but no boundary.
            if ($r -eq 'loadpoint.writable' -and -not (& $evTok $ev 'loader-class')) {
                $by = & $evTok $ev 'loaded-by'
                if ($by -match '\bas SYSTEM\b' -and (& $loadPointReplaceable $ev)) { return @{ Class = 'system'; How = "loaded-by=$by" } }
                return $null
            }
            if ($r -eq 'service.unquoted-path') {
                $uq = & $unquotedPrefixes $ev
                if (-not $uq) { & $noteOpen $r "$($f.File) (image not read from '$ev')"; return $null }
                foreach ($x in $uq.Prefixes) {
                    $pdir = _normDir $x.Dir
                    $df = @($ddFindings | Where-Object { $pdir -and (& $wDirOf $_).Dir -eq $pdir } | Select-Object -First 1)
                    if (-not $df.Count) { continue }
                    $how = "prefix '$($x.Prefix)' is in user-writable $($df[0].File) [$($df[0].RuleId)]"
                    foreach ($pf in $privFindings) {
                        if ("$($pf.RuleId)" -eq 'process.running-as-system' -and (_normDir "$($pf.Subject)") -eq (_normDir $uq.Image)) { return @{ Class = 'system'; How = "$how, image observed running as SYSTEM" } }
                    }
                    return @{ Class = 'service-account'; How = "$how, account and start type not read by that check" }
                }
                # No prefix at all: the space is in front of the arguments, nothing can be planted.
                if ($uq.Prefixes.Count) { & $noteOpen $r ("$($f.File) (" + (@($uq.Prefixes | ForEach-Object { "$($_.Dir) for $($_.Prefix).exe" }) -join ', ') + ')') }
                return $null
            }
            $b = & $boundaryOf $f
            if (-not $b) { return $null }
            if ($leadRules -contains $r -and "$($f.Confidence)" -notlike 'Confirmed*') {
                $at = "$($f.File)"
                if ($b.Where) { $at = "$at (plant in $($b.Where))" }
                if ($loaderGoal.ContainsKey($b.Class)) { & $noteOpen $r $at }
                return $null
            }
            $how = "loader=$($b.Loader)"
            if ($b.Where) { $how = "$how, plant=$($b.Where)" }
            return @{ Class = $b.Class; How = $how }
        }
        $privbinFrom = @{}
        foreach ($f in $all) {
            if ("$($f.Confidence)" -match 'Likely-FP' -or "$($f.RuleId)" -notmatch $catById['prim.privbin'].Rx) { continue }
            $pc = & $privbinClass $f
            if (-not $pc -or -not $loaderGoal.ContainsKey($pc.Class)) { continue }
            $node = $loaderGoal[$pc.Class].Node
            if (-not $present.ContainsKey($node)) { $present[$node] = $f; $privbinFrom[$node] = New-Object 'System.Collections.Generic.List[string]' }
            $privbinFrom[$node].Add("$($f.RuleId) $($f.File) ($($pc.How))")
        }

        # RELATIONAL JOINS for DLL plants. Each link is read from the findings themselves, not
        # from which categories happen to be present:
        #
        #   (a) static import-table finding with boundary=true. The check that raised it
        #       measured both halves for ONE importer: a standard user can place the plant
        #       (writable load directory, or a machine PATH directory it can write or create)
        #       and that importer runs privileged (service, privileged task, elevation
        #       manifest). loader-class decides the goal.
        #   (b) phantom import-table finding whose load directory is writable
        #       (load-dir writable=true, no plant-blocked=) and whose importer is the image of a
        #       process observed running as SYSTEM (process.running-as-system Subject). Privilege measured at run
        #       time instead of from service or task registration. Not for
        #       dllsearch.sideload-candidate: its File is the first importer while its
        #       writability token covers all importers, so the two halves can belong to
        #       different importers.
        #   (a) and (b) can both hold for one finding; the strongest goal is kept.
        #   (c) runtime NAME NOT FOUND probe (dll-search.name-not-found) whose probed directory
        #       IS a directory a standard user can write: path.writable-entry,
        #       acl.programdata-user-writable, or install-dir.user-writable / acl.user-writable
        #       carrying item=dir. A writable FILE is never widened to its parent directory, and
        #       comhijack.* is not a directory finding. SYSTEM when a process.running-as-system
        #       finding names the same PID, HIGH with a process.impactful-privileges match,
        #       otherwise code execution in the probing process. The user's own profile PATH
        #       sink (sink=user-profile: writable only by its owner) joins only a privileged
        #       PID; a process of that same user loading a plant of that user crosses nothing.
        #
        # One goal per importer and DLL: pe-imports.phantom and dllsearch.phantom-dll describe
        # the same import and share Subject '<importer>|<dll>', so the graph dedupes on it.
        $dllStaticRx = '^(dllsearch\.(phantom-dll|delayload-phantom|sideload-candidate)|pe-imports\.phantom|pinvoke\.(bare-name|dynamic-load-bare-name))$'
        $dllSeen = New-Object 'System.Collections.Generic.HashSet[string]'
        $addDllGoal = {
            param($src, [string]$goalId, [string]$goalLabel, [string]$sev, [string]$how, [string]$evidence, [string]$text)
            $key = "$goalId|$($src.RuleId)|$($src.File)|$($src.Title)"
            if ("$($src.Subject)") { $key = "subject|$($src.Subject)" }
            if (-not $dllSeen.Add($key)) { return }
            # No privileged token observed: code execution in the probing process, which is not
            # a privileged loader and is not claimed as one.
            $rid = 'attackgraph.dll-plant-privileged-loader'
            $tpre = 'DLL plant reaches a privileged loader'
            $capId = 'cap.dllloader'
            $capLabel = 'Loaded by a privileged process'
            if ($goalId -eq 'goal.rce') {
                $rid = 'attackgraph.dll-plant-writable-dir'
                $tpre = 'DLL plant in a user-writable directory reaches the probing process'
                $capId = 'cap.dllprobe'
                $capLabel = 'Loaded by the probing process'
            }
            $nodes['ATTACKER'] = @{ Shape = 'stadium'; Label = 'Attacker' }
            $nodes['prim.hijackname'] = @{ Shape = 'rect'; Label = $catById['prim.hijackname'].Label }
            $nodes[$capId] = @{ Shape = 'rect'; Label = $capLabel }
            $nodes[$goalId] = @{ Shape = 'hex'; Label = $goalLabel }
            & $addEdge 'ATTACKER' 'prim.hijackname' $false 'plant'
            & $addEdge 'prim.hijackname' $capId $false $how
            & $addEdge $capId $goalId $false $null
            $out.Add((New-TcpkFinding -Module 'chain' -RuleId $rid -Severity $sev `
                    -Confidence 'Inferred' -Cwe @('CWE-427','CWE-269') `
                    -Title "${tpre}: $($src.Title)" `
                    -File $src.File `
                    -Evidence ("$evidence [$($src.RuleId)]") `
                    -Description $text))
        }
        $dllFindings = @($all | Where-Object {
            "$($_.Confidence)" -notmatch 'Likely-FP' -and "$($_.RuleId)" -match $dllStaticRx
        })
        $goalRank = @{ 'goal.system' = 3; 'goal.svcacct' = 2; 'goal.elevated' = 2; 'goal.privtoken' = 2; 'goal.rce' = 1 }
        $post = 'Confirm on the target that the planted file loads (for example with a lab copy and a load trace) before reporting.'
        foreach ($df in $dllFindings) {
            $ev = "$($df.Evidence)"
            if (& $isFolded $df) { & $noteOpen 'aggregated' "$($df.RuleId)"; continue }
            $cands = New-Object 'System.Collections.Generic.List[object]'
            # (a) boundary measured by the check itself
            $b = & $boundaryOf $df
            if ($b -and $loaderGoal.ContainsKey($b.Class)) {
                $lg = $loaderGoal[$b.Class]
                $where = $b.Where
                if (-not $where) { $where = 'see the finding Evidence' }
                $pre = "A standard user can place this DLL where the importer's loader looks for it ($where), and the importer runs as $($b.Loader). "
                $cands.Add(@{ Goal = $lg.Goal; Label = $lg.Label; Sev = $lg.Sev; Ev = "loader=$($b.Loader); plant=$where"; Text = ($pre + $lg.Text + ' ' + $post) })
            }
            # (b) writable load directory + importer observed running as SYSTEM
            # Not when the check says that the plant is blocked: DependentLoadFlags keep the search
            # out of that directory, or a policy of the process refuses the file. An audit saved
            # before the check wrote plant-blocked= has only the flags, 0x800.
            if ("$($df.RuleId)" -ne 'dllsearch.sideload-candidate' -and (& $evTok $ev 'load-dir writable') -eq 'true' -and
                -not (& $evTok $ev 'plant-blocked') -and (& $evTok $ev 'dependent-load-flags') -ne '0x800') {
                $imp = _normDir "$($df.File)"
                if ($imp) {
                    foreach ($pf in $privFindings) {
                        if ("$($pf.RuleId)" -ne 'process.running-as-system') { continue }
                        if ((_normDir "$($pf.Subject)") -ne $imp) { continue }
                        $ld = & $evTok $ev 'load-dir'
                        $cands.Add(@{ Goal = 'goal.system'; Label = 'Local privilege escalation to SYSTEM'; Sev = 'CRITICAL'; Ev = "importer=$($df.File); load-dir=$ld; privileged-process=$($pf.Title) [$($pf.RuleId)]"; Text = ("The DLL's load directory ($ld) is writable by a standard user and the importer itself was observed running as SYSTEM: $($pf.Title). A plant there runs in that process. " + $post) })
                        break
                    }
                }
            }
            if ($cands.Count -eq 0) { continue }
            $best = @($cands | Sort-Object -Property @{ Expression = { $goalRank[$_.Goal] }; Descending = $true } | Select-Object -First 1)[0]
            & $addDllGoal $df $best.Goal $best.Label $best.Sev 'loader' $best.Ev $best.Text
        }
        # (c) runtime probe in a directory a standard user can write
        $probeFindings = @($all | Where-Object {
            "$($_.Confidence)" -notmatch 'Likely-FP' -and "$($_.RuleId)" -eq 'dll-search.name-not-found' -and "$($_.File)" -and
            # INFO: the grant is the one Windows sets and the process is not privileged, or the
            # directory is in the profile of an administrator, who gains nothing by planting.
            "$($_.Severity)" -ne 'INFO'
        })
        $wDirFindings = @($all | Where-Object {
            if ("$($_.Confidence)" -match 'Likely-FP' -or -not "$($_.File)") { return $false }
            $r = "$($_.RuleId)"
            if ($r -eq 'path.writable-entry') { return $true }
            if ($r -eq 'acl.programdata-user-writable') { return ((& $evTok "$($_.Evidence)" 'item') -ne 'files') }
            if ($r -eq 'install-dir.user-writable' -or $r -eq 'acl.user-writable') {
                return ((& $evTok "$($_.Evidence)" 'item') -eq 'dir')
            }
            return $false
        })
        # Every prim.priv finding carries "<name> (PID n)" in File; Subject is not needed here.
        $privByPid = @($all | Where-Object {
            "$($_.Confidence)" -notmatch 'Likely-FP' -and "$($_.RuleId)" -match $privRx
        })
        function _volRel([string]$p) {
            # ETW reports \Device\HarddiskVolumeN\...; findings report C:\... . Compare the
            # volume-relative part. Two volumes with the same relative path would collide, which
            # is why this stays Inferred.
            if (-not $p) { return '' }
            $x = ($p -replace '/', '\').TrimEnd('\').ToLowerInvariant()
            $x = $x -replace '^\\device\\harddiskvolume\d+', ''
            $x = $x -replace '^\\\\\?\\', ''
            $x = $x -replace '^[a-z]:', ''
            # A volume root ('D:\', '\Device\HarddiskVolume4') is '\', so root equals root.
            if (-not $x) { return '\' }
            return $x
        }
        # One goal per probed path, the strongest: several PIDs (a SYSTEM service and its
        # user-level child) can probe the same file.
        $probeBest = [ordered]@{}
        $keepProbe = {
            param($nf, [string]$goalId, [string]$goalLabel, [string]$sev, [string]$evidence, [string]$text)
            $pk = _volRel "$($nf.File)"
            $cur = $probeBest[$pk]
            if ($cur -and $goalRank[$cur.Goal] -ge $goalRank[$goalId]) { return }
            $probeBest[$pk] = @{ Src = $nf; Goal = $goalId; Label = $goalLabel; Sev = $sev; Ev = $evidence; Text = $text }
        }
        foreach ($nf in $probeFindings) {
            $probeDir = _volRel (_parentOf "$($nf.File)")
            if (-not $probeDir) { continue }
            $pidTok = ''
            $pm = [regex]::Match("$($nf.Evidence)", 'PID=(\d+)')
            if ($pm.Success) { $pidTok = $pm.Groups[1].Value }
            foreach ($wf in $wDirFindings) {
                # A path.writable-entry File is the PATH directory; the other three are the
                # directory itself (item=dir). No parent widening, and the probed directory
                # must BE the measured one: a writable ancestor says nothing about a
                # subdirectory (the ACL walks report each writable subdirectory on its own,
                # and the ProgramData check measures first-level directories only).
                $wDir = _volRel "$($wf.File)"
                if (-not $wDir) { continue }
                if ($wDir -ne $probeDir) { continue }
                $sysPf = $null; $tokPf = $null
                if ($pidTok) {
                    $pidRx = '\(PID ' + $pidTok + '\)'
                    foreach ($pf in $privByPid) {
                        if ("$($pf.File)" -notmatch $pidRx) { continue }
                        if ("$($pf.RuleId)" -eq 'process.running-as-system') { $sysPf = $pf; break }
                        if (-not $tokPf) { $tokPf = $pf }
                    }
                }
                $wfEv = "$($wf.Evidence)"
                $ownSink = ((& $evTok $wfEv 'sink') -eq 'user-profile' -or $wfEv -like '*user-writable by design*')
                if ($ownSink -and -not $sysPf -and -not $tokPf) { continue }
                $evx = "probe=$($nf.File); PID=$pidTok; user-writable=$($wf.File) [$($wf.RuleId)]"
                $pre = "PID $pidTok asked '$probeDir' for a DLL and got NAME NOT FOUND, and that directory is writable by a standard user ($($wf.RuleId))."
                if ($sysPf) {
                    & $keepProbe $nf 'goal.system' 'Local privilege escalation to SYSTEM' 'CRITICAL' "$evx; privileged-process=$($sysPf.Title)" ("$pre The same PID was observed running as SYSTEM ($($sysPf.Title)). A file planted under that name loads into the privileged process. Confirm the load on the target before reporting.")
                } elseif ($tokPf) {
                    & $keepProbe $nf 'goal.privtoken' 'Code execution in a process holding impactful privileges' 'HIGH' "$evx; privileged-process=$($tokPf.Title)" ("$pre The same PID holds enabled impactful token privileges ($($tokPf.Title)), so code planted there runs with them. Reaching SYSTEM from those privileges is a further step that is not shown here. Confirm the load on the target before reporting.")
                } else {
                    & $keepProbe $nf 'goal.rce' 'Code execution in the app' 'HIGH' $evx ("$pre A file planted under that name loads into that process with its privileges. No privileged token was observed for this PID, so this is not claimed as an escalation; it is one when the process runs as a different user from the one who plants.")
                }
                break
            }
        }
        foreach ($pb in $probeBest.Values) {
            & $addDllGoal $pb.Src $pb.Goal $pb.Label $pb.Sev 'probe' $pb.Ev $pb.Text
        }
        if ($dllSeen.Count -gt 0) { $anyGoal = $true }

        # RELATIONAL JOIN: a uiAccess=true image whose own directory, or image file, is
        # user-writable. uiAccess lets a process send input to and read the UI of higher-integrity
        # windows; if the image (or a file it loads) is plantable by a standard user, the
        # attacker runs code WITH uiAccess and can click through or scrape an elevated /
        # Administrator-Protection UI. Same soundness rule as the privileged-image join above:
        # PROVEN by path equality, not co-presence, so a separate writable ProgramData
        # folder the binary never loads from does not match. HIGH not CRITICAL: uiAccess drives
        # elevated UI, it is not direct SYSTEM execution. uac.ui-access carries its image in
        # -File (Test-TcpkUacManifest). No co-presence recipe is added, for the reason on
        # goal.system: co-presence of a uiAccess binary and an unrelated writable path is noise.
        $uiaFindings = @($all | Where-Object {
            "$($_.Confidence)" -notmatch 'Likely-FP' -and "$($_.RuleId)" -match '^uac\.ui-access' -and "$($_.File)"
        })
        $uaSeen = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($uf in $uiaFindings) {
            $imgDir = _normDir (_parentOf "$($uf.File)")
            if (-not $imgDir) { continue }
            foreach ($df in $ddFindings) {
                # Same rule as the privileged-image join: the image's own directory or the
                # image file, never a writable ancestor.
                $w = & $wDirOf $df
                $uImg = _normDir "$($uf.File)"
                $wDir = ''
                if ($w.Dir -and $w.Dir -eq $imgDir) { $wDir = $w.Dir }
                elseif ($w.File -and $uImg -and $w.File -eq $uImg) { $wDir = $w.File }
                if (-not $wDir) { continue }
                $key = "$imgDir|$wDir|uia"
                if (-not $uaSeen.Add($key)) { continue }
                $anyGoal = $true
                $nodes['ATTACKER']     = @{ Shape = 'stadium'; Label = 'Attacker' }
                $nodes['cap.uiaccess'] = @{ Shape = 'rect'; Label = 'uiAccess=true image' }
                $nodes['prim.loaddir'] = @{ Shape = 'rect'; Label = $catById['prim.loaddir'].Label }
                $nodes['goal.uiaccess'] = @{ Shape = 'hex'; Label = 'Drive elevated UI via UIAccess' }
                & $addEdge 'ATTACKER' 'prim.loaddir' $false 'local'
                & $addEdge 'prim.loaddir' 'cap.uiaccess' $false 'plant'
                & $addEdge 'cap.uiaccess' 'goal.uiaccess' $false $null
                $out.Add((New-TcpkFinding -Module 'chain' -RuleId 'attackgraph.uiaccess-plantable' -Severity 'HIGH' `
                        -Confidence 'Inferred' -Cwe @('CWE-1021','CWE-269') `
                        -Title "uiAccess image runs from a user-writable directory: $($uf.Title)" `
                        -File $uf.File `
                        -Evidence ("uiAccess-image=$($uf.File); user-writable=$($df.File) [$($df.RuleId)]") `
                        -Description ("A binary manifesting uiAccess=true runs from '$imgDir', and '$wDir' (its directory " +
                            "or the image itself) is writable by a standard user ($($df.RuleId)). uiAccess lets the process send input to and " +
                            "read the UI of higher-integrity windows, so planting or replacing a file it loads runs " +
                            "attacker code with uiAccess, which can drive or scrape an elevated / Administrator-Protection " +
                            "UI (for example confirming a consent prompt). The link is proven by path equality, not " +
                            "co-presence. Confirm which file " +
                            "the process loads from that directory and that the ACL grant is reachable by a non-admin.")))
            }
        }

        foreach ($g in $goals) {
            $satisfied = @($g.Recipes | Where-Object { $r = $_; @($r | Where-Object { $present.ContainsKey($_) }).Count -eq @($r).Count })
            if (-not $satisfied.Count) { continue }
            $anyGoal = $true
            $nodes['ATTACKER'] = @{ Shape = 'stadium'; Label = 'Attacker' }
            $nodes[$g.Id] = @{ Shape = 'hex'; Label = $g.Label }
            $contrib = New-Object 'System.Collections.Generic.HashSet[string]'
            foreach ($r in $satisfied) {
                $entries = @($r | Where-Object { $catById[$_].Role -eq 'entry' })
                $prims = @($r | Where-Object { $catById[$_].Role -eq 'prim' })
                $evas = @($r | Where-Object { $catById[$_].Role -eq 'evasion' })
                foreach ($c in $r) {
                    [void]$contrib.Add($c)
                    $shape = if ($catById[$c].Role -eq 'evasion') { 'evasion' } else { 'rect' }
                    $nodes[$c] = @{ Shape = $shape; Label = $catById[$c].Label }
                }
                if ($entries.Count) {
                    foreach ($e in $entries) { & $addEdge 'ATTACKER' $e $false $null; foreach ($p in $prims) { & $addEdge $e $p $false $null } }
                } else {
                    foreach ($p in $prims) {
                        $how = 'local'
                        if ($catById[$p].Via) { $how = $catById[$p].Via }
                        & $addEdge 'ATTACKER' $p $false $how
                    }
                }
                foreach ($p in $prims) { & $addEdge $p $g.Id $false $null }
                foreach ($ev in $evas) { foreach ($p in $prims) { & $addEdge $ev $p $true 'hides' } }
            }
            $names = @($contrib | ForEach-Object { $catById[$_].Label })
            # Name the findings behind a writable privileged binary: which one it is decides the goal.
            $from = @($contrib | Where-Object { $privbinFrom.ContainsKey($_) } | ForEach-Object { $privbinFrom[$_].ToArray() } | Select-Object -Unique)
            $fromEv = ''
            $fromText = ''
            if ($from.Count) {
                $fromEv = '; from ' + (@($from | Select-Object -First 3) -join ', ')
                if ($from.Count -gt 3) { $fromEv = "$fromEv (+$($from.Count - 3) more)" }
                $fromText = "`r`nWritable by a standard user: " + ($from -join '; ') + '.'
            }
            $out.Add((New-TcpkFinding -Module 'chain' -RuleId 'attackgraph.reachable-goal' -Severity $g.Sev `
                    -Confidence 'Inferred' -Cwe ([string[]]$g.Cwe) `
                    -Title "Attack path reaches: $($g.Label)" `
                    -Evidence ("via " + ($names -join ' + ') + $fromEv) `
                    -Description ("The findings form a path to '$($g.Label)': " + ($names -join ' -> ') + ".$fromText`r`nThis is a correlation across the finding set (attack-path graph); confirm each link end to end. See the attackgraph.render diagram for the full graph.")))
        }

        # The path joins above compare the file or directory of two findings, which an aggregated
        # row no longer names. Said only when both sides of a join are there.
        $joinLeft = @($privFindings) + @($probeFindings) + @($uiaFindings)
        if ($ddFindings.Count -and ($joinLeft.Count -or $open.Contains('service.unquoted-path'))) {
            foreach ($f in (@($ddFindings) + $joinLeft)) { if (& $isFolded $f) { & $noteOpen 'aggregated' "$($f.RuleId)" } }
        }
        $openWhy = @{
            'aggregated' = 'Each row stands for several findings and no longer names the file, directory or loader of each, so a path can be missing here or be stronger than shown. Get-TcpkAttackGraph -OutDir <audit folder> reads every finding from findings-full.json; run the audit again if the folder has no such file.'
            'service.writable-binary' = 'The image can be replaced, but this row does not give the account and the start type of the service, and a standard user cannot start a disabled service. servicebin.user-writable gives both and no such finding here names the image.'
            'scheduled-task.user-writable' = 'Write access to the task file is not enough: Task Scheduler refuses a file that does not match the hash in HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache. The check reads the file only; check who can write that key.'
            'service.unquoted-path' = 'No finding names one of these directories as writable by a standard user. An audit measures its target and what is below it, not the directories above: check their ACLs.'
            'service.env-path-plant' = 'A standard user can place the DLL in a PATH directory of the service. That the service searches that PATH for it was not established: confirm it with a trace of the DLL search.'
            'service.startdir-plant' = 'A standard user can place the DLL in the start directory of the service program. That the program searches its current directory for it was not established: confirm it with a trace of the DLL search.'
            'dllsearch.cwd-plant' = 'A standard user can place the DLL in the working directory of the scheduled task. That the program searches its current directory for it was not established: confirm it with a trace of the DLL search.'
            'shim.sdb-writable' = 'A standard user can replace the shim database. That Windows opens this file for the privileged program was not established: confirm it with a trace of that program.'
            'shim.injectdll-plantable' = 'A standard user can decide the DLL that the shim database injects. That the shim engine loads it into the privileged program was not established: confirm it with a trace of that program.'
            'dllsearch.loadlibrary-plantable' = 'A standard user can place the DLL where the privileged program would find a name it passes to LoadLibrary. That the call runs, and with that name and search, was not established: confirm it with a trace of the DLL search.'
            'msi.repair-source-writable' = 'A standard user can write a source folder of the installed package. That a repair takes the package from that folder was not established: confirm it with a log of a repair.'
            'jni.loadlibrary-path-plant' = 'A standard user can place a library in a directory the privileged JVM searches for a name the Java code passes to loadLibrary. That this call runs on Windows was not established: confirm it with a trace of the DLL search.'
            'jni.jvm-plantable' = 'A standard user can replace or create a JVM file of a privileged Java service or task. That the process loads this file and not another candidate was not established: confirm it with the list of modules of the running service.'
        }
        $noteText = ''
        foreach ($k in $open.Keys) {
            $items = $open[$k].ToArray()
            $what = (@($items | Select-Object -First 5) -join ', ')
            if ($items.Count -gt 5) { $what = "$what (+$($items.Count - 5) more)" }
            if ($k -eq 'aggregated') { $what = "aggregated row(s) ($($items -join ', '))" } else { $what = "$k $what" }
            $noteText = "$noteText`r`nNOT JUDGED: $what. $($openWhy[$k])"
        }
        if ($noteText) { $noteText = "`r`n$noteText" }
        if (-not $fromFolder) {
            # The aggregator also keeps one of two findings with the same label and leaves no trace.
            $noteText = "$noteText`r`n`r`nThe findings came from the pipeline. Invoke-TcpkAudit returns one row for several findings of one rule; for the result of an audit use Get-TcpkAttackGraph -OutDir <audit folder>."
        }

        if (-not $anyGoal) {
            $title = 'No end-to-end attack path correlated'
            if ($open.Count) { $title = "$title; some findings were not judged" }
            $out.Add((New-TcpkFinding -Module 'chain' -RuleId 'attackgraph.no-path' -Severity 'INFO' -Confidence 'Inferred' `
                    -Title $title `
                    -Description ('No goal recipe was fully satisfied by the current findings. Individual findings may still matter; this only means no complete entry->primitive->goal path was assembled.' + $noteText)))
            return $out.ToArray()
        }

        # render Mermaid
        $lines = New-Object System.Collections.Generic.List[string]
        $lines.Add('flowchart LR')
        foreach ($k in $nodes.Keys) {
            $n = $nodes[$k]; $id = _nid $k; $lbl = ($n.Label -replace '"', "'")
            switch ($n.Shape) {
                'stadium' { $lines.Add("  $id([`"$lbl`"])") }
                'hex' { $lines.Add("  $id{{`"$lbl`"}}") }
                'evasion' { $lines.Add("  $id[/`"$lbl`"/]") }
                default { $lines.Add("  $id[`"$lbl`"]") }
            }
        }
        foreach ($e in $edges) { $lines.Add($e) }
        $mermaid = ($lines -join "`r`n")

        $out.Add((New-TcpkFinding -Module 'chain' -RuleId 'attackgraph.render' -Severity 'INFO' -Confidence 'Inferred' `
                -Title 'Attack-path graph (Mermaid)' `
                -Evidence "$($nodes.Count) node(s), $($edges.Count) edge(s)" `
                -Description ("Attack-path graph as a Mermaid flowchart (paste into any Mermaid renderer):`r`n`r`n``````mermaid`r`n$mermaid`r`n``````$noteText")))

        return $out.ToArray()
    }
}
