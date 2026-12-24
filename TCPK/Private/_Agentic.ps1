# TCPK agent engine -- internals.
#
# The read/analyze helpers behind the ReAct agent (Invoke-TcpkAgentAudit) and
# Invoke-TcpkAgentConverse: module discovery, on-demand decompile + IL sink view,
# AI line-review, PCAP/replay/IDOR/JWT analysis, hex/structure inspection and the
# attack-path graph. Discovery-only -- every helper reads or analyzes, never the
# exploit bucket, and the decompile view reuses the SHARED callsite map so it
# matches exactly what the IL verifier proves.

# --- decompile / IL view ------------------------------------------------------
# Reuses the Cecil bridge (_Decompile.ps1) and the SHARED sink map so the workbench's
# "sink-bearing methods" match exactly what the IL verifier proves. Discovery-only:
# reads IL, never executes the target.

# The sink specs the workbench flags on: every sink from the SHARED callsite map (so the
# decompile view matches what the IL verifier proves) PLUS the high-value deserialization
# types (which live in their own detector, not the callsite map). Built once per session.
function Get-TcpkAgentSinkSpecs {
    if ($script:TcpkAgentSinkSpecs) { return $script:TcpkAgentSinkSpecs }
    $list = New-Object 'System.Collections.Generic.List[object]'
    foreach ($kv in (Get-TcpkCallsiteSinkMap).GetEnumerator()) {
        foreach ($s in $kv.Value.Sinks) { $list.Add([pscustomobject]@{ T = "$($s.T)"; M = "$($s.M)"; Mo = [bool]$s.Mo }) }
    }
    foreach ($t in @(
        'System.Runtime.Serialization.Formatters.Binary.BinaryFormatter',
        'System.Runtime.Serialization.NetDataContractSerializer',
        'System.Web.UI.LosFormatter','System.Web.UI.ObjectStateFormatter',
        'System.Messaging.BinaryMessageFormatter','SoapFormatter',
        'System.Xml.Serialization.XmlSerializer','System.Runtime.Serialization.DataContractSerializer'
    )) { $list.Add([pscustomobject]@{ T = $t; M = ''; Mo = $false }) }
    $script:TcpkAgentSinkSpecs = $list
    return $list
}

# If a called method (Cecil MethodReference) matches a sink spec, return a short label
# ("Process.Start"); else $null. Respects M (exact method on a type) / Mo (P/Invoke
# method-name) / bare-T (any member of the type) so it does NOT over-flag -- e.g. a call
# to System.Environment::get_NewLine is NOT the GetEnvironmentVariable sink.
function Get-TcpkAgentSinkHit {
    param($Mref)
    if (-not $Mref) { return $null }
    $declFull = "$($Mref.DeclaringType.FullName)"; $declLeaf = "$($Mref.DeclaringType.Name)"; $name = "$($Mref.Name)"
    foreach ($s in (Get-TcpkAgentSinkSpecs)) {
        if ($s.Mo) {
            if ($name -like "*$($s.T)*") { return $name }
        } elseif ($s.M) {
            if ($declFull -like "*$($s.T)*" -and $name -eq $s.M) { return "$declLeaf.$name" }
        } else {
            if ($declFull -like "*$($s.T)*") { return "$declLeaf.$name" }
        }
    }
    return $null
}

# GET /api/agent/modules?target= -- list the managed .NET modules in a target (the single
# file, or every first-party DLL/EXE under a directory). Counts only; cheap.
function Get-TcpkAgentModules {
    [CmdletBinding()] param([Parameter(Mandatory)][AllowEmptyString()][string]$Target, [switch]$Summary)
    $p = Resolve-TcpkWebTarget $Target
    if (-not $p) { if ($Summary) { return @{ modules = @(); nativeModules = @(); scanned = 0; managed = 0; native = 0 } } else { return @() } }
    $files = if (Test-Path -LiteralPath $p -PathType Container) {
        @(Get-ChildItem -LiteralPath $p -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.dll','.exe' })
    } else { @(Get-Item -LiteralPath $p) }
    $out = New-Object 'System.Collections.Generic.List[object]'
    $nat = New-Object 'System.Collections.Generic.List[object]'
    foreach ($f in $files) {
        if ($f.Extension -notin '.dll','.exe') { continue }
        if (Test-TcpkIsFrameworkFile $f.Name) { continue }
        $asm = Get-TcpkCecilAssembly $f.FullName
        if (-not $asm) {
            # not managed .NET -- native PE (C/C++/Go/Rust). Listed for the -Summary
            # (workbench) caller so the user can pick it for a PE/hardening view.
            if ($Summary -and $nat.Count -lt 500) { $nat.Add([ordered]@{ name = $f.Name; path = $f.FullName; kind = 'native'; size = [int64]$f.Length }) }
            continue
        }
        $tc = 0; $mc = 0
        try { foreach ($t in $asm.MainModule.GetTypes()) { $tc++; foreach ($m in $t.Methods) { if ($m.HasBody) { $mc++ } } } } catch { }
        $out.Add([ordered]@{ name = $f.Name; path = $f.FullName; kind = 'managed'; types = $tc; methods = $mc })
        if ($out.Count -ge 200) { break }
    }
    # NOTE: default (non-Summary) return is managed-only -- the autonomous agent + auto
    # primary-target picker must never be handed a native DLL to "decompile".
    if ($Summary) { return @{ modules = @($out.ToArray()); nativeModules = @($nat.ToArray()); scanned = @($files).Count; managed = $out.Count; native = $nat.Count } }
    @($out.ToArray())
}

# POST /api/agent/runtime {check, process, path} -- run ONE read-only Runtime\ check and
# return its findings. Discovery-only by construction: a FIXED whitelist maps a check id to
# a cmdlet + how it is invoked (process / system-wide / target-path). The gated ETW DLL-hijack
# trace and the heavy memory dump are deliberately NOT in the map, so this pane can never
# launch, instrument, or dump a target -- it only reads live state.
# Test-TcpkClipboardSecrets and Test-TcpkDllSearchTrace are also deliberately excluded: both
# are time-bounded LIVE CAPTURES (the clipboard check polls for -DurationSec, default 30s),
# not instant reads, so they would block a single request/response for their whole window.
# They stay GUI-only, where a progress bar and cancellation fit; this is intentional, not a gap.
function Get-TcpkAgentRuntime {
    [CmdletBinding()] param([string]$Check, [string]$Process, [string]$Path)
    $map = @{
        'loaded-modules'  = @{ fn = 'Test-TcpkLoadedModulePaths';      kind = 'proc' }
        'module-sigs'     = @{ fn = 'Test-TcpkLoadedModuleSignatures'; kind = 'proc' }
        'listening-ports' = @{ fn = 'Test-TcpkListeningPorts';         kind = 'proc' }
        'process-token'   = @{ fn = 'Test-TcpkProcessToken';           kind = 'proc' }
        'mitigations'     = @{ fn = 'Test-TcpkProcessMitigations';     kind = 'proc' }
        'process-dacl'    = @{ fn = 'Test-TcpkProcessDacl';            kind = 'proc' }
        'env-secrets'     = @{ fn = 'Test-TcpkProcessEnvSecrets';      kind = 'proc' }
        'child-procs'     = @{ fn = 'Test-TcpkChildProcesses';         kind = 'proc' }
        'handles'         = @{ fn = 'Test-TcpkHandleEnumeration';      kind = 'proc' }
        'windows'         = @{ fn = 'Test-TcpkWindowEnumeration';      kind = 'proc' }
        'gui-inspector'   = @{ fn = 'Test-TcpkGuiInspector';           kind = 'proc' }
        'memory-regions'  = @{ fn = 'Test-TcpkMemoryRegions';         kind = 'proc' }
        'thread-dacls'    = @{ fn = 'Test-TcpkThreadDacl';            kind = 'proc' }
        'token-dacl'      = @{ fn = 'Test-TcpkTokenDacl';             kind = 'proc' }
        'virtualization'  = @{ fn = 'Test-TcpkProcessVirtualization'; kind = 'proc' }
        'handle-dacls'    = @{ fn = 'Test-TcpkHandleDacl';            kind = 'proc' }
        'thread-start'    = @{ fn = 'Test-TcpkThreadStart';           kind = 'proc' }
        'service-dll'     = @{ fn = 'Test-TcpkServiceDll';            kind = 'path' }
        'appinit-dlls'    = @{ fn = 'Test-TcpkAppInitDlls';           kind = 'path' }
        'load-points'     = @{ fn = 'Test-TcpkRegistryLoadPoints';    kind = 'path' }
        'installer-dll'   = @{ fn = 'Test-TcpkInstallerPlanting';     kind = 'path' }
        'jni-native'      = @{ fn = 'Test-TcpkJavaNativeLoad';        kind = 'path' }
        'named-pipes'     = @{ fn = 'Test-TcpkNamedPipes';             kind = 'sys' }
        'pipe-dacls'      = @{ fn = 'Test-TcpkNamedPipeDacl';          kind = 'sys' }
        'alpc'            = @{ fn = 'Test-TcpkMailslotsAlpc';          kind = 'sys' }
        'com-objects'     = @{ fn = 'Test-TcpkComObjects';             kind = 'path' }
        'named-objects'   = @{ fn = 'Test-TcpkNamedObjects';           kind = 'path' }
        'rpc-surface'     = @{ fn = 'Test-TcpkRpcSurface';             kind = 'path' }
    }
    $spec = $map["$Check"]
    if (-not $spec) { return @{ error = 'unknown or non-discovery check' } }
    $fs = @()
    try {
        switch ($spec.kind) {
            'proc' { if (-not $Process) { return @{ error = 'process name required' } }; $fs = @(& $spec.fn -ProcessName $Process) }
            'sys'  { $fs = @(& $spec.fn) }
            'path' { $p = Resolve-TcpkWebTarget $Path; if (-not $p) { return @{ error = 'target path required (set one in step 2)' } }; $fs = @(& $spec.fn -Path $p) }
        }
    } catch { return @{ error = "$($_.Exception.Message)" } }
    @{ check = "$Check"; findings = @($fs | Where-Object { $_ } | ForEach-Object {
        [ordered]@{ sev = "$($_.Severity)"; conf = "$($_.Confidence)"; rule = "$($_.RuleId)"; title = "$($_.Title)"; evidence = "$($_.Evidence)"; file = "$($_.File)" }
    }) }
}

# GET /api/agent/proclist -- running processes for the Process (live watch) picker. Read-only.
function Get-TcpkAgentProcList {
    $list = New-Object System.Collections.Generic.List[object]
    try { Get-Process -ErrorAction SilentlyContinue | Sort-Object ProcessName | ForEach-Object { $list.Add(@{ name = "$($_.ProcessName)"; pid = $_.Id }) } } catch {}
    return @{ procs = $list.ToArray() }
}
# POST /api/agent/procmon {proc} -- a full read-only snapshot of ONE running process for the
# live-watch view (identity, memory, loaded modules, TCP connections, child processes). The
# browser polls this on an interval. Observes only -- never launches / injects / dumps.
function Get-TcpkAgentProcmon {
    [CmdletBinding()] param([string]$Proc)
    $t = "$Proc".Trim(); if (-not $t) { return @{ error = 'no process' } }
    $p = $null
    if ($t -match '^\d+$') { try { $p = Get-Process -Id ([int]$t) -ErrorAction Stop } catch {} }
    if (-not $p -and $t -match '\(pid\s+(\d+)\)') { try { $p = Get-Process -Id ([int]$Matches[1]) -ErrorAction Stop } catch {} }
    if (-not $p) { $nm = $t -replace '\.exe$', ''; try { $p = Get-Process -Name $nm -ErrorAction Stop | Select-Object -First 1 } catch {} }
    if (-not $p) { return @{ error = "process not found: $t" } }
    $pid2 = $p.Id
    $path = ''; try { $path = $p.MainModule.FileName } catch { $path = '(access denied)' }
    $desc = ''; $comp = ''; $prod = ''; $fver = ''
    try { $fvi = $p.MainModule.FileVersionInfo; $desc = "$($fvi.FileDescription)"; $comp = "$($fvi.CompanyName)"; $prod = "$($fvi.ProductName)"; $fver = "$($fvi.FileVersion)" } catch {}
    $ci = $null; try { $ci = @(Get-TcpkCimSafe -ClassName Win32_Process -Filter "ProcessId=$pid2")[0] } catch {}
    $parent = ''; $cmd = ''; if ($ci) { $parent = "$($ci.ParentProcessId)"; $cmd = "$($ci.CommandLine)" }
    $owner = ''; try { if ($ci) { $ow = $ci | Invoke-CimMethod -MethodName GetOwner -ErrorAction SilentlyContinue; if ($ow -and $ow.User) { $owner = "$($ow.Domain)\$($ow.User)" } } } catch {}
    $started = ''; try { $started = $p.StartTime.ToString('yyyy-MM-dd HH:mm:ss') } catch {}
    $prio = ''; try { $prio = "$($p.PriorityClass)" } catch {}
    $sess = ''; try { $sess = "$($p.SessionId)" } catch {}
    $mods = New-Object System.Collections.Generic.List[object]
    try { foreach ($m in $p.Modules) { $mn = ''; $mf = ''; try { $mn = "$($m.ModuleName)" } catch {}; try { $mf = "$($m.FileName)" } catch {}; $mods.Add(@{ name = $mn; path = $mf }) } } catch {}
    $conns = New-Object System.Collections.Generic.List[object]
    try { foreach ($c in (Get-NetTCPConnection -OwningProcess $pid2 -ErrorAction SilentlyContinue)) { $conns.Add(@{ local = "$($c.LocalAddress):$($c.LocalPort)"; remote = "$($c.RemoteAddress):$($c.RemotePort)"; state = "$($c.State)" }) } } catch {}
    $kids = New-Object System.Collections.Generic.List[object]
    try { foreach ($k in (Get-TcpkCimSafe -ClassName Win32_Process -Filter "ParentProcessId=$pid2")) { $kids.Add(@{ name = "$($k.Name)"; pid = $k.ProcessId }) } } catch {}
    $cpu = 0; try { $cpu = [Math]::Round($p.CPU, 1) } catch {}
    return @{
        ok = $true; pid = $pid2; name = "$($p.ProcessName)"; path = $path; desc = $desc; company = $comp; product = $prod; fver = $fver
        parent = $parent; user = $owner; started = $started; priority = $prio; session = $sess; cmd = $cmd
        ws = [Math]::Round($p.WorkingSet64 / 1MB, 1); priv = [Math]::Round($p.PrivateMemorySize64 / 1MB, 1)
        peak = [Math]::Round($p.PeakWorkingSet64 / 1MB, 1); virt = [Math]::Round($p.VirtualMemorySize64 / 1MB, 1)
        handles = $p.HandleCount; threads = $p.Threads.Count; cpu = $cpu
        modules = $mods.ToArray(); conns = $conns.ToArray(); children = $kids.ToArray()
    }
}

# POST /api/agent/audit-binary {dll} -- a FOCUSED, per-binary static audit of ONE module.
# The Decompile pane's "Audit selected" used to call /api/run (a full app audit) per DLL, so
# it re-discovered the whole app (e.g. an Electron app.asar) and returned identical whole-app
# findings for every binary. This runs only the FILE-SCOPED checks against the single file, so
# results are actually about that binary (PE hardening, IL/native sinks, secrets, TLS, deser,
# signing). Discovery-only: reads the file, never executes it.
function Get-TcpkAgentBinaryAudit {
    [CmdletBinding()] param([string]$Dll)
    $p = Resolve-TcpkWebTarget $Dll
    if (-not $p -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { return @{ error = 'file not found' } }
    $fs = New-Object System.Collections.Generic.List[object]
    foreach ($c in 'Test-TcpkPeMitigations','Test-TcpkCallsites','Test-TcpkSecrets','Test-TcpkTlsBypass','Test-TcpkDeserialization') {
        if (-not (Get-Command $c -ErrorAction SilentlyContinue)) { continue }
        try { foreach ($f in @(& $c -Path $p)) { if ($f) { $fs.Add($f) } } } catch { }
    }
    # Per-file Authenticode: emit a finding when the binary is not validly signed.
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
        if ("$($sig.Status)" -ne 'Valid') {
            $fs.Add([pscustomobject]@{ Severity = 'MEDIUM'; Confidence = 'Confirmed'; RuleId = 'authenticode.pe-not-signed'; Title = "$(Split-Path $p -Leaf) is not validly Authenticode-signed (status: $($sig.Status))"; Evidence = "$($sig.Status)"; File = (Split-Path $p -Leaf) })
        }
    } catch { }
    @{ dll = (Split-Path $p -Leaf); findings = @($fs | Where-Object { $_ } | ForEach-Object {
        [ordered]@{ sev = "$($_.Severity)"; conf = "$($_.Confidence)"; rule = "$($_.RuleId)"; title = "$($_.Title)"; evidence = "$($_.Evidence)" }
    }) }
}

# --- Asar extraction + hex view (agentic) -------------------------------------
# For an Electron target the developer's real code is JavaScript inside resources\app.asar.
# These routes extract the asar to a temp folder so the operator can browse/analyse the JS,
# and provide a bounded hex view of any in-scope file. Discovery-only: files are read, never
# executed. Extracted dirs are tracked so file reads can be scoped to them (anti-traversal).
$script:TcpkAgentAsarDirs = @{}

# POST /api/agent/asar {target} -- find the largest .asar under the target and unpack it to a
# temp folder, returning the file list. Reuses the asar layout from Get-TcpkAsarNpmComponents.
function Get-TcpkAgentAsar {
    [CmdletBinding()] param([string]$Target)
    $p = Resolve-TcpkWebTarget $Target
    if (-not $p) { return @{ error = 'target not found (pick one in step 2)' } }
    $dir = if (Test-Path -LiteralPath $p -PathType Container) { $p } else { Split-Path -Parent $p }
    $asar = Get-ChildItem -LiteralPath $dir -Recurse -File -Filter '*.asar' -ErrorAction SilentlyContinue | Sort-Object Length -Descending | Select-Object -First 1
    if (-not $asar) { return @{ error = 'no .asar found under the target (not an Electron app?)' } }
    # NO SIZE CAP. The old '-gt 400MB -> error' refused to extract exactly the archives an
    # analyst most needs opened, and ReadAllBytes on everything under it pulled the entire
    # archive into memory to copy files out of it. Only the HEADER has to be resident; each
    # entry is then read by seeking, so peak memory is the largest single entry, not the asar.
    $asarLen = $asar.Length
    $fsA = $null
    try {
        $fsA = [System.IO.FileStream]::new($asar.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
               ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        if ($asarLen -lt 16) { return @{ error = 'asar too small / invalid' } }
        $hdr = New-Object byte[] 16
        if ($fsA.Read($hdr, 0, 16) -lt 16) { return @{ error = 'asar too small / invalid' } }
        $headerObjSize = [System.BitConverter]::ToUInt32($hdr, 4)
        $jsonSize = [System.BitConverter]::ToUInt32($hdr, 12)
        if (($jsonSize + 16) -gt $asarLen) { return @{ error = 'asar header invalid' } }
        $jb = New-Object byte[] ([int]$jsonSize)
        $jr = 0
        while ($jr -lt [int]$jsonSize) {
            $rr = $fsA.Read($jb, $jr, [int]$jsonSize - $jr)
            if ($rr -le 0) { break }
            $jr += $rr
        }
        if ($jr -lt [int]$jsonSize) { return @{ error = 'asar header truncated' } }
        $tree = [System.Text.Encoding]::UTF8.GetString($jb, 0, [int]$jsonSize) | ConvertFrom-Json
        $base = 8 + $headerObjSize
        $outDir = Join-Path (Get-TcpkWorkDir -Kind 'extract') ('asar-' + [System.Guid]::NewGuid().ToString('N').Substring(0, 10))
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
        $rootFull = [System.IO.Path]::GetFullPath($outDir)
        $files = New-Object System.Collections.Generic.List[object]
        $stack = New-Object System.Collections.Generic.Stack[object]
        $stack.Push([pscustomobject]@{ node = $tree; rel = '' })
        # These two caps bound EXTRACTION WORK, not reading, and they used to drop entries
        # with a bare 'continue' -- so a truncated extract looked like a complete one.
        # Counted now and reported in the result.
        $total = [int64]0; $cap = [int64]200MB
        $skippedBytes = 0; $skippedCount = 0
        while ($stack.Count) {
            $cur = $stack.Pop()
            if (-not $cur.node.files) { continue }
            foreach ($prop in $cur.node.files.PSObject.Properties) {
                $child = $prop.Value
                $childRel = if ($cur.rel) { "$($cur.rel)/$($prop.Name)" } else { "$($prop.Name)" }
                if ($child.files) { $stack.Push([pscustomobject]@{ node = $child; rel = $childRel }); continue }
                if ($null -eq $child.offset) { continue }
                $sz = [int64]$child.size; $off = $base + [int64]$child.offset
                if ($sz -lt 0 -or ($off + $sz) -gt $asarLen) { continue }
                if (($total + $sz) -gt $cap) { $skippedBytes++; continue }
                if ($files.Count -ge 8000) { $skippedCount++; continue }
                $dest = Join-Path $outDir ($childRel -replace '/', '\')
                # zip-slip guard: a malicious asar entry name must not escape the extract root
                $destFull = [System.IO.Path]::GetFullPath($dest)
                if (-not $destFull.StartsWith($rootFull + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
                $ddir = Split-Path -Parent $dest
                if ($ddir -and -not (Test-Path -LiteralPath $ddir)) { New-Item -ItemType Directory -Path $ddir -Force | Out-Null }
                $buf = New-Object 'byte[]' $sz
                if ($sz -gt 0) {
                    $fsA.Position = $off
                    $bread = 0
                    while ($bread -lt $sz) {
                        $rr = $fsA.Read($buf, $bread, [int][Math]::Min([int]::MaxValue, $sz - $bread))
                        if ($rr -le 0) { break }
                        $bread += $rr
                    }
                    if ($bread -lt $sz) { continue }
                }
                [System.IO.File]::WriteAllBytes($dest, $buf)
                $files.Add([ordered]@{ path = $childRel; size = $sz })
                $total += $sz
            }
        }
        $script:TcpkAgentAsarDirs[$outDir] = $true
        $trunc = ''
        if ($skippedBytes -gt 0) { $trunc = "$skippedBytes entr(ies) not extracted: the 200 MB extraction budget was reached. The archive was read in full; the listing below is partial." }
        if ($skippedCount -gt 0) { $trunc = ("$trunc " + "$skippedCount entr(ies) not extracted: the 8000-file limit was reached.").Trim() }
        return @{ asar = $asar.FullName; outDir = $outDir; count = $files.Count; bytes = $total; truncated = $trunc; files = @($files.ToArray() | Sort-Object { $_.path }) }
    } catch { return @{ error = "$($_.Exception.Message)" } }
    finally { if ($fsA) { $fsA.Dispose() } }
}

# POST /api/agent/asar-file {dir, rel} -- read one extracted file's text (bounded), scoped to
# the tracked extract dir so a '..' cannot escape it.
function Get-TcpkAgentAsarFile {
    [CmdletBinding()] param([string]$Dir, [string]$Rel)
    if (-not $Dir -or -not $script:TcpkAgentAsarDirs.ContainsKey($Dir)) { return @{ error = 'unknown extract dir (extract first)' } }
    $full = try { [System.IO.Path]::GetFullPath((Join-Path $Dir ($Rel -replace '/', '\'))) } catch { return @{ error = 'bad path' } }
    $root = ([System.IO.Path]::GetFullPath($Dir)).TrimEnd('\') + '\'
    if (-not $full.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) { return @{ error = 'path outside the extract dir' } }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { return @{ error = 'file not found' } }
    $sz = (Get-Item -LiteralPath $full).Length
    $cap = [int64]512KB
    $bytes = [System.IO.File]::ReadAllBytes($full)
    $trunc = $false
    if ($bytes.Length -gt $cap) { $b2 = New-Object 'byte[]' $cap; [System.Array]::Copy($bytes, 0, $b2, 0, $cap); $bytes = $b2; $trunc = $true }
    @{ path = $Rel; size = $sz; truncated = $trunc; text = [System.Text.Encoding]::UTF8.GetString($bytes); full = $full }
}

# POST /api/agent/hex {path, offset, length} -- a bounded hex + ASCII page of any in-scope file
# (a native DLL, or a file from an extracted asar). Read-only, chunked (files can be huge).
function Get-TcpkAgentHex {
    [CmdletBinding()] param([string]$Path, [int]$Offset = 0, [int]$Length = 2048)
    $p = Resolve-TcpkWebTarget $Path
    if (-not $p -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { return @{ error = 'file not found' } }
    if ($Length -le 0 -or $Length -gt 8192) { $Length = 2048 }
    if ($Offset -lt 0) { $Offset = 0 }
    $fi = Get-Item -LiteralPath $p
    $total = [int64]$fi.Length
    if ($Offset -ge $total) { return @{ path = $fi.Name; size = $total; offset = $Offset; rows = @() } }
    $count = [int][Math]::Min([int64]$Length, $total - $Offset)
    $buf = New-Object 'byte[]' $count
    $fsr = [System.IO.File]::OpenRead($p)
    try { [void]$fsr.Seek($Offset, 'Begin'); [void]$fsr.Read($buf, 0, $count) } finally { $fsr.Dispose() }
    $rows = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $count; $i += 16) {
        $n = [Math]::Min(16, $count - $i)
        $hex = New-Object System.Text.StringBuilder
        $asc = New-Object System.Text.StringBuilder
        for ($j = 0; $j -lt 16; $j++) {
            if ($j -lt $n) {
                $bv = $buf[$i + $j]
                [void]$hex.Append(('{0:x2} ' -f $bv))
                $ch = if ($bv -ge 32 -and $bv -lt 127) { [char]$bv } else { '.' }
                [void]$asc.Append($ch)
            } else { [void]$hex.Append('   ') }
            if ($j -eq 7) { [void]$hex.Append(' ') }
        }
        $rows.Add([ordered]@{ off = ('{0:x8}' -f ($Offset + $i)); hex = $hex.ToString().TrimEnd(); ascii = $asc.ToString() })
    }
    @{ path = $fi.Name; size = $total; offset = $Offset; length = $count; rows = @($rows.ToArray()) }
}

# POST /api/agent/inspect {path, offset} -- Data Inspector: interpret the 16 bytes at an offset
# as int/uint 8/16/32/64 (LE + BE), float/double, ASCII / UTF-16, and a u32 epoch timestamp.
function Get-TcpkAgentHexInspect {
    [CmdletBinding()] param([string]$Path, [int64]$Offset = 0)
    $p = Resolve-TcpkWebTarget $Path
    if (-not $p -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { return @{ error = 'file not found' } }
    if ($Offset -lt 0) { $Offset = 0 }
    $total = [int64](Get-Item -LiteralPath $p).Length
    if ($Offset -ge $total) { return @{ error = 'offset past end of file' } }
    $n = [int][Math]::Min([int64]16, $total - $Offset)
    $buf = New-Object 'byte[]' 16
    $fsr = [System.IO.File]::OpenRead($p)
    try { [void]$fsr.Seek($Offset, 'Begin'); [void]$fsr.Read($buf, 0, $n) } finally { $fsr.Dispose() }
    $be = { param($len) $c = New-Object 'byte[]' $len; [System.Array]::Copy($buf, 0, $c, 0, $len); [System.Array]::Reverse($c); , $c }
    $rows = New-Object System.Collections.Generic.List[object]
    $add = { param($k, $v) $rows.Add([ordered]@{ n = $k; v = "$v" }) }
    & $add 'int8'      ([sbyte]$buf[0]);            & $add 'uint8'     ($buf[0])
    & $add 'int16 LE'  ([System.BitConverter]::ToInt16($buf, 0));  & $add 'int16 BE' ([System.BitConverter]::ToInt16((& $be 2), 0))
    & $add 'uint16 LE' ([System.BitConverter]::ToUInt16($buf, 0)); & $add 'uint16 BE'([System.BitConverter]::ToUInt16((& $be 2), 0))
    & $add 'int32 LE'  ([System.BitConverter]::ToInt32($buf, 0));  & $add 'int32 BE' ([System.BitConverter]::ToInt32((& $be 4), 0))
    & $add 'uint32 LE' ([System.BitConverter]::ToUInt32($buf, 0)); & $add 'uint32 BE'([System.BitConverter]::ToUInt32((& $be 4), 0))
    & $add 'int64 LE'  ([System.BitConverter]::ToInt64($buf, 0));  & $add 'uint64 LE'([System.BitConverter]::ToUInt64($buf, 0))
    & $add 'float LE'  ([System.BitConverter]::ToSingle($buf, 0)); & $add 'double LE'([System.BitConverter]::ToDouble($buf, 0))
    $asc = -join (0..([Math]::Min(15, $n - 1)) | ForEach-Object { $b = $buf[$_]; if ($b -ge 32 -and $b -lt 127) { [char]$b } else { '.' } })
    & $add 'ASCII (16)' $asc
    try { & $add 'UTF-16 (8)' (([System.Text.Encoding]::Unicode.GetString($buf, 0, 16)) -replace '[\x00-\x1f]', '.') } catch { }
    try { $u = [System.BitConverter]::ToUInt32($buf, 0); if ($u -gt 0 -and $u -lt 4102444800) { & $add 'u32 as epoch' ([System.DateTimeOffset]::FromUnixTimeSeconds($u).UtcDateTime.ToString('u')) } } catch { }
    @{ offset = $Offset; size = $total; rows = @($rows.ToArray()) }
}

# Naive byte-substring search (fine for typical DLL/asar sizes); returns -1 if not found.
function Find-TcpkBytesIndex {
    [CmdletBinding()] param([byte[]]$Hay, [byte[]]$Needle, [int64]$Start)
    $nlen = $Needle.Length; if ($nlen -eq 0) { return [int64]-1 }
    $lim = $Hay.Length - $nlen
    for ($i = [int]([Math]::Max([int64]0, $Start)); $i -le $lim; $i++) {
        $ok = $true
        for ($j = 0; $j -lt $nlen; $j++) { if ($Hay[$i + $j] -ne $Needle[$j]) { $ok = $false; break } }
        if ($ok) { return [int64]$i }
    }
    return [int64]-1
}

# POST /api/agent/hexfind {path, query, kind, from} -- find the next 'hex' or 'ascii' match at
# or after 'from'. Reads the whole file (size-guarded).
function Get-TcpkAgentHexFind {
    [CmdletBinding()] param([string]$Path, [string]$Query, [string]$Kind = 'auto', [int64]$From = 0)
    $p = Resolve-TcpkWebTarget $Path
    if (-not $p -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { return @{ error = 'file not found' } }
    if ([string]::IsNullOrEmpty($Query)) { return @{ error = 'empty search' } }

    # Shared with the desktop GUI via Find-TcpkByteMatches. This used to carry its own copy
    # of the matcher supporting 'hex' and 'ascii' only, which meant searching a Windows
    # binary for a string it demonstrably contains returned nothing: Windows stores string
    # literals as UTF-16LE. Two copies of the same matcher also meant fixing one left the
    # other wrong, which is what happened.
    $valid = @('auto', 'ascii', 'utf8', 'utf16le', 'hex', 'regex')
    if (-not $Kind) { $Kind = 'auto' }
    if ($valid -notcontains $Kind) { return @{ error = "unknown kind '$Kind'; use one of: $($valid -join ', ')" } }

    $res = $null
    try { $res = Find-TcpkByteMatches -Path $p -Query $Query -Kind $Kind -From $From -MaxMatches 200 }
    catch { return @{ error = "$(("$($_.Exception.Message)" -split "`n")[0])" } }

    $hits = @($res.Matches | ForEach-Object {
        @{ offset = [int64]$_.Offset; hex = ('0x' + ([int64]$_.Offset).ToString('x')); length = $_.Length; kind = $_.Kind }
    })
    return @{
        matches   = $hits
        count     = $hits.Count
        truncated = [bool]$res.Truncated
        # -1 keeps the old contract for the existing "jump to next" caller.
        offset    = $(if ($hits.Count) { [int64]$hits[0].offset } else { [int64]-1 })
    }
}

# POST /api/agent/structure {path, pattern, base} -- apply a byte pattern and return the
# decoded header rows. Same engine as the desktop Byte Pattern mode and Get-TcpkFileStructure.
function Get-TcpkAgentStructure {
    [CmdletBinding()] param([string]$Path, [string]$Pattern, [int64]$Base = 0)
    if (-not $Pattern) {
        # No pattern named: list what is available rather than erroring, so the UI can
        # populate its dropdown from the same call.
        $out = @()
        try { $out = @(Get-TcpkFileStructure -ListPatterns | ForEach-Object { @{ name = $_.Name; fields = $_.Fields } }) } catch { }
        return @{ patterns = $out }
    }
    $p = Resolve-TcpkWebTarget $Path
    if (-not $p -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { return @{ error = 'file not found' } }
    try {
        # Get-TcpkFileStructure emits ONE object per row (it deliberately does not forward the
        # engine's comma-wrapped array), so this pipeline sees a row at a time. It did not
        # always: when the wrapper was forwarded, every field arrived in a single iteration,
        # [int64]$_.Offset threw on an Object[], and the catch below turned the whole panel
        # into "error". BytePattern.Tests.ps1 pins the contract this relies on.
        $rows = @(Get-TcpkFileStructure -Path $p -Pattern $Pattern -BaseOffset $Base | ForEach-Object {
            @{ name = $_.Name; offset = [int64]$_.Offset; hex = ('0x' + ([int64]$_.Offset).ToString('x'))
               size = $_.Size; type = $_.Type; value = "$($_.Value)"; status = $_.Status
               color = ('#{0:x2}{1:x2}{2:x2}' -f $_.R, $_.G, $_.B) }
        })
        return @{ rows = $rows; count = $rows.Count; badRows = @($rows | Where-Object { $_.status -ne 'ok' }).Count }
    } catch { return @{ error = "$(("$($_.Exception.Message)" -split "`n")[0])" } }
}

# POST /api/agent/embedded {path} -- signature scan for formats embedded at arbitrary offsets.
function Get-TcpkAgentEmbedded {
    [CmdletBinding()] param([string]$Path)
    $p = Resolve-TcpkWebTarget $Path
    if (-not $p) { return @{ error = 'path not found' } }
    try {
        $f = @(Test-TcpkEmbeddedBlobs -Path $p)
        return @{
            findings = @($f | ForEach-Object {
                @{ rule = "$($_.RuleId)"; severity = "$($_.Severity)"; title = "$($_.Title)"
                   file = "$($_.File)"; evidence = "$($_.Evidence)" }
            })
            count = @($f).Count
        }
    } catch { return @{ error = "$(("$($_.Exception.Message)" -split "`n")[0])" } }
}

# POST /api/agent/filediff {a, b} -- whole-file diff summary. The hex overlay only compares
# the page on screen, so "no differences here" was indistinguishable from "identical files".
function Get-TcpkAgentFileDiff {
    [CmdletBinding()] param([string]$A, [string]$B)
    $pa = Resolve-TcpkWebTarget $A
    $pb = Resolve-TcpkWebTarget $B
    if (-not $pa -or -not (Test-Path -LiteralPath $pa -PathType Leaf)) { return @{ error = 'first file not found' } }
    if (-not $pb -or -not (Test-Path -LiteralPath $pb -PathType Leaf)) { return @{ error = 'comparison file not found' } }
    try {
        $r = Get-TcpkFileDiffSummary -PathA $pa -PathB $pb
        return @{
            identical = [bool]$r.Identical; lengthA = [int64]$r.LengthA; lengthB = [int64]$r.LengthB
            commonLength = [int64]$r.CommonLength; differingBytes = [int64]$r.DifferingBytes
            firstDifference = [int64]$r.FirstDifference
            firstHex = $(if ($r.FirstDifference -ge 0) { '0x' + ([int64]$r.FirstDifference).ToString('x') } else { '' })
            lengthDelta = [int64]$r.LengthDelta; truncated = [bool]$r.Truncated
        }
    } catch { return @{ error = "$(("$($_.Exception.Message)" -split "`n")[0])" } }
}

function Get-TcpkAgentHexStrings {
    [CmdletBinding()] param([string]$Path, [int]$Min = 4, [string]$Filter = '', [string]$Kind = 'both', [int]$Cap = 2000)
    $p = Resolve-TcpkWebTarget $Path
    if (-not $p -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { return @{ error = 'file not found' } }
    if ($Min -lt 2) { $Min = 2 } elseif ($Min -gt 200) { $Min = 200 }
    if ($Cap -lt 1) { $Cap = 1 } elseif ($Cap -gt 20000) { $Cap = 20000 }
    $len = 0
    try { $len = (Get-Item -LiteralPath $p -ErrorAction Stop).Length } catch { return @{ error = 'file not readable' } }

    $lat   = [System.Text.Encoding]::GetEncoding(28591)   # Latin1: 1 byte <-> 1 char, offsets preserved
    $flt   = "$Filter"
    $cmp   = [System.StringComparison]::OrdinalIgnoreCase
    $hits  = New-Object System.Collections.Generic.List[object]
    $seen  = @{}                                          # absolute offset -> already recorded
    $total = 0
    # Overlap must exceed the longest string we will report (300 chars, 600 bytes wide),
    # so a string lying across a chunk boundary is fully present in the next chunk.
    $chunk = 16MB
    $ov    = 64KB

    $fs = $null
    try {
        $fs = [System.IO.FileStream]::new($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
              ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        $buf = New-Object byte[] ($chunk + $ov)
        $pos = [int64]0
        while ($pos -lt $len) {
            $fs.Position = $pos
            $want = [int][Math]::Min($buf.Length, $len - $pos)
            $got = 0
            while ($got -lt $want) {
                $r = $fs.Read($buf, $got, $want - $got)
                if ($r -le 0) { break }
                $got += $r
            }
            if ($got -le 0) { break }
            $text = $lat.GetString($buf, 0, $got)

            if ($Kind -eq 'both' -or $Kind -eq 'ascii') {
                foreach ($m in ([regex]::Matches($text, "[\x20-\x7E]{$Min,}"))) {
                    $abs = $pos + $m.Index
                    if ($seen.ContainsKey("a$abs")) { continue }
                    $v = $m.Value
                    if ($flt -and $v.IndexOf($flt, $cmp) -lt 0) { continue }
                    $seen["a$abs"] = $true
                    $total++
                    if ($hits.Count -lt $Cap) {
                        if ($v.Length -gt 300) { $v = $v.Substring(0, 300) }
                        $hits.Add([pscustomobject]@{ offset = [int64]$abs; kind = 'a'; text = $v })
                    }
                }
            }
            if ($Kind -eq 'both' -or $Kind -eq 'wide') {
                foreach ($m in ([regex]::Matches($text, "(?:[\x20-\x7E]\x00){$Min,}"))) {
                    $abs = $pos + $m.Index
                    if ($seen.ContainsKey("w$abs")) { continue }
                    $v = [System.Text.Encoding]::Unicode.GetString($buf, $m.Index, $m.Length)
                    if ($flt -and $v.IndexOf($flt, $cmp) -lt 0) { continue }
                    $seen["w$abs"] = $true
                    $total++
                    if ($hits.Count -lt $Cap) {
                        if ($v.Length -gt 300) { $v = $v.Substring(0, 300) }
                        $hits.Add([pscustomobject]@{ offset = [int64]$abs; kind = 'w'; text = $v })
                    }
                }
            }
            if ($got -lt $want) { break }
            $pos += $chunk
        }
    } catch {
    } finally { if ($fs) { $fs.Dispose() } }

    $items = @($hits | Sort-Object offset)
    @{ items = $items; total = $total; capped = [bool]($total -gt $items.Count); min = $Min; size = $len }
}

# POST /api/agent/native {dll} -- for a NON-.NET (native) PE: exploit-mitigation
# (ASLR/DEP/CFG/...) flags, Authenticode signing, high-risk imported APIs, and
# import/export counts. Read-only PE parse -- the target is never executed. This is
# what the workbench shows when the user selects a native DLL (Cecil can't read it).
function Get-TcpkAgentNativePe {
    [CmdletBinding()] param([Parameter(Mandatory)][AllowEmptyString()][string]$Dll)
    $p = Resolve-TcpkWebTarget $Dll
    if (-not $p -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { return @{ error = 'file not found' } }
    $info = Read-TcpkPe -Path $p
    if (-not $info) { return @{ error = 'not a readable PE file' } }

    $arch = switch ($info.Machine) { 0x8664 {'x64'} 0x14C {'x86'} 0xAA64 {'ARM64'} 0x1C0 {'ARM'} 0x1C4 {'ARM'} default { ('0x{0:X}' -f $info.Machine) } }

    $hb = @{ ASLR = 0x0040; DEP = 0x0100; CFG = 0x4000; HighEntropyVA = 0x0020; ForceIntegrity = 0x0080 }
    $hard = [ordered]@{}
    foreach ($k in 'ASLR','DEP','CFG','HighEntropyVA','ForceIntegrity') { $hard[$k] = [bool]($info.DllCharacteristics -band $hb[$k]) }
    $hard['SafeSEH'] = "$($info.SafeSeh)"
    $hard['GS']      = "$($info.StackCookie)"
    $missing = @(); foreach ($n in 'ASLR','DEP','CFG') { if (-not $hard[$n]) { $missing += $n } }
    $status = if (-not $hard['ASLR'] -or -not $hard['DEP']) { 'WEAK' } elseif ($missing.Count) { 'PARTIAL' } else { 'HARDENED' }

    $sign = @{ status = 'unknown'; signer = '' }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
        $sign.status = "$($sig.Status)"
        if ($sig.SignerCertificate) { $sign.signer = "$($sig.SignerCertificate.Subject)" }
    } catch { }

    $risky = @{
        'CreateProcessW'='spawns a child process';'CreateProcessA'='spawns a child process';'CreateProcessAsUserW'='spawns a process as another user';'WinExec'='spawns a child process';'ShellExecuteW'='launches a program or URL';'ShellExecuteA'='launches a program or URL';'ShellExecuteExW'='launches a program or URL';'system'='shell command execution';'_wsystem'='shell command execution';'_popen'='shell pipe execution';
        'WriteProcessMemory'='process-injection primitive';'VirtualAllocEx'='process-injection primitive';'CreateRemoteThread'='remote-thread injection';'SetWindowsHookExW'='global hook / injection';'QueueUserAPC'='APC injection';'NtMapViewOfSection'='section-mapping injection';
        'LoadLibraryW'='dynamic library load';'LoadLibraryA'='dynamic library load';'LoadLibraryExW'='dynamic library load';'GetProcAddress'='dynamic symbol resolution';
        'strcpy'='unbounded copy (overflow risk)';'strcat'='unbounded concat (overflow risk)';'sprintf'='unbounded format (overflow risk)';'gets'='unbounded input (overflow risk)';'lstrcpyW'='legacy unbounded copy';'lstrcatW'='legacy unbounded concat';'wcscpy'='unbounded wide copy';'_snwprintf'='non-terminating format';
        'URLDownloadToFileW'='downloads a remote file';'InternetOpenUrlW'='HTTP fetch';'WinHttpConnect'='HTTP connection';'HttpSendRequestW'='HTTP request';
        'RegSetValueExW'='writes the registry';'RegCreateKeyExW'='creates registry keys';
        'WinVerifyTrust'='signature verification (check if bypassable)';'CryptDecrypt'='decrypts data';'CryptEncrypt'='encrypts data'
    }
    # $info.Imports holds DLL names. The $risky table is keyed by FUNCTION names, so the
    # lookup has to run over the imported functions, which come from the function-level reader.
    $imp = @($info.Imports)
    $fnNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    $fnInfo = $null
    try { $fnInfo = Get-TcpkPeFunctionImports -Path $p } catch { }
    if ($fnInfo) {
        foreach ($tbl in @($fnInfo.Imported, $fnInfo.DelayImported)) {
            if (-not $tbl) { continue }
            foreach ($k in @($tbl.Keys)) { foreach ($fn in @($tbl[$k])) { if ($fn) { [void]$fnNames.Add("$fn") } } }
        }
    }
    $hits = New-Object 'System.Collections.Generic.List[object]'
    foreach ($fn in ($fnNames | Sort-Object)) { if ($risky.ContainsKey("$fn")) { $hits.Add([ordered]@{ api = "$fn"; note = $risky["$fn"] }) } }

    return @{
        file = (Split-Path $p -Leaf); arch = $arch; managed = $false
        hardening = $hard; hardeningStatus = $status; missing = ($missing -join ', ')
        signing = $sign
        importsTotal = $imp.Count; importedFunctions = $fnNames.Count; exportsTotal = @($info.Exports).Count
        riskyImports = @($hits.ToArray())
        exportsSample = @(@($info.Exports) | Select-Object -First 12)
    }
}

# POST /api/agent/decompile {dll, method?} -- with no method: the module's type/method
# totals + the methods that INVOKE a sink (the ones worth reading). With a method
# ("Type::Method"): that method's IL body, each instruction flagged if it calls a sink.
function Get-TcpkAgentDecompile {
    [CmdletBinding()] param([Parameter(Mandatory)][AllowEmptyString()][string]$Dll, [string]$Method)
    $p = Resolve-TcpkWebTarget $Dll
    if (-not $p) { return @{ error = 'module not found' } }
    if (-not (Initialize-TcpkCecil)) { return @{ error = 'decompiler unavailable -- bundle Mono.Cecil into tools\ILSpy\' } }
    $asm = Get-TcpkCecilAssembly $p
    if (-not $asm) { return @{ error = 'not a managed .NET assembly' } }

    if ("$Method") {
        $md = $null
        foreach ($t in $asm.MainModule.GetTypes()) {
            foreach ($m in $t.Methods) { if ("$($t.FullName)::$($m.Name)" -eq $Method) { $md = $m; break } }
            if ($md) { break }
        }
        if (-not $md) { return @{ error = 'method not found' } }
        $il = New-Object 'System.Collections.Generic.List[object]'
        if ($md.HasBody) {
            $n = 0
            foreach ($ins in $md.Body.Instructions) {
                $arg = if ($null -ne $ins.Operand) { "$($ins.Operand)" } else { Get-TcpkIlArgName $md $ins }
                $mref = $ins.Operand -as [Mono.Cecil.MethodReference]
                $isSink = [bool](Get-TcpkAgentSinkHit $mref)
                if ($arg.Length -gt 130) { $arg = $arg.Substring(0, 130) + '...' }
                $il.Add([ordered]@{ off = ('IL_{0:X4}' -f $ins.Offset); op = "$($ins.OpCode.Name)"; arg = $arg; sink = $isSink })
                $n++; if ($n -ge 400) { break }
            }
        }
        return @{ method = "$($md.DeclaringType.FullName)::$($md.Name)"; sig = "$($md.FullName)"; il = @($il.ToArray()) }
    }

    $methods = New-Object 'System.Collections.Generic.List[object]'
    $tc = 0; $mc = 0
    foreach ($t in $asm.MainModule.GetTypes()) {
        $tc++
        foreach ($m in $t.Methods) {
            if (-not $m.HasBody) { continue }
            $mc++
            if ($methods.Count -ge 120) { continue }
            $hits = New-Object 'System.Collections.Generic.List[string]'
            foreach ($ins in $m.Body.Instructions) {
                $mref = $ins.Operand -as [Mono.Cecil.MethodReference]
                $lbl = Get-TcpkAgentSinkHit $mref
                if ($lbl) { [void]$hits.Add($lbl) }
            }
            if ($hits.Count) { $methods.Add([ordered]@{ name = "$($t.FullName)::$($m.Name)"; sinks = @($hits | Select-Object -Unique | Select-Object -First 5) }) }
        }
    }
    return @{ module = (Split-Path $p -Leaf); types = $tc; methods = $mc; interesting = @($methods.ToArray()) }
}

# --- Phase 3: AI line-by-line review (agentic) ---------------------------------
# The selected agent reads ONE method's decompiled IL and judges exploitability; the
# deterministic IL reachability (caller scan) is computed alongside so the UI shows
# proven facts next to the model's opinion. Mirrors Invoke-TcpkLlmCodeJudgment's policy:
# the LLM is ADVISORY -- reachability/sinks are the ground truth. Cloud egress is gated.

# Deterministic reachability for one method: public / virtual / entry-point / event-
# handler-shaped / has an in-assembly caller. The caller set is scanned once per assembly.
function Get-TcpkAgentReachable {
    param($Asm, $Method)
    if (-not $script:TcpkAgentCalledCache) { $script:TcpkAgentCalledCache = @{} }
    $key = "$($Asm.FullName)"
    $called = $script:TcpkAgentCalledCache[$key]
    if (-not $called) {
        $called = New-Object 'System.Collections.Generic.HashSet[string]'
        try {
            foreach ($t in $Asm.MainModule.GetTypes()) {
                foreach ($m in $t.Methods) {
                    if (-not $m.HasBody) { continue }
                    foreach ($ins in $m.Body.Instructions) { $r = $ins.Operand -as [Mono.Cecil.MethodReference]; if ($r) { [void]$called.Add($r.FullName) } }
                }
            }
        } catch { }
        $script:TcpkAgentCalledCache[$key] = $called
    }
    $handlerRx = '^(On[A-Z]|.*_(Click|Load|Closing|Closed|Changed|Tick)$|Handle|Execute$|CanExecute$)'
    return [bool]($Method.IsPublic -or $Method.IsVirtual -or $called.Contains($Method.FullName) -or ("$($Method.Name)" -match $handlerRx))
}

# POST /api/agent/review {dll, method, provider?, model?, apiKey?, baseUrl?, allowCloud?}
function Get-TcpkAgentReview {
    [CmdletBinding()] param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Dll,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Method,
        $Agent
    )
    $p = Resolve-TcpkWebTarget $Dll
    if (-not $p) { return @{ error = 'module not found' } }
    if (-not "$Method") { return @{ error = 'no method selected' } }
    if (-not (Initialize-TcpkCecil)) { return @{ error = 'decompiler unavailable -- bundle Mono.Cecil into tools\ILSpy\' } }
    $asm = Get-TcpkCecilAssembly $p
    if (-not $asm) { return @{ error = 'not a managed .NET assembly' } }

    $md = $null
    foreach ($t in $asm.MainModule.GetTypes()) { foreach ($m in $t.Methods) { if ("$($t.FullName)::$($m.Name)" -eq $Method) { $md = $m; break } }; if ($md) { break } }
    if (-not $md) { return @{ error = 'method not found' } }

    $ilLines = New-Object 'System.Collections.Generic.List[string]'
    $sinks = New-Object 'System.Collections.Generic.List[string]'
    if ($md.HasBody) {
        $n = 0
        foreach ($ins in $md.Body.Instructions) {
            $arg = if ($null -ne $ins.Operand) { "$($ins.Operand)" } else { Get-TcpkIlArgName $md $ins }
            if ($arg.Length -gt 140) { $arg = $arg.Substring(0, 140) + '...' }
            $ilLines.Add(('IL_{0:X4}  {1} {2}' -f $ins.Offset, $ins.OpCode.Name, $arg))
            $lbl = Get-TcpkAgentSinkHit ($ins.Operand -as [Mono.Cecil.MethodReference]); if ($lbl) { [void]$sinks.Add($lbl) }
            $n++; if ($n -ge 400) { break }
        }
    }
    $sinkList = @($sinks | Select-Object -Unique)
    $ilText = ($ilLines -join "`n")
    $reach = Get-TcpkAgentReachable -Asm $asm -Method $md

    # apply the chosen agent + gate cloud egress (no IL leaves the box for a local agent)
    if ($Agent) { try { Set-TcpkWebLlmConfig -Body $Agent } catch { } }
    $cloud = $false; try { $cloud = [bool](Test-TcpkLlmIsCloud) } catch { }
    if ($cloud) {
        if ($Agent -and $Agent.allowCloud) { $script:TcpkLlmCloudEnabled = $true }
        else { return @{ error = 'cloud agent selected but cloud egress is OFF -- enable "allow cloud egress" in step 1'; reachable = $reach; sinks = $sinkList; il = $ilText } }
    }
    $avail = $false; try { $avail = [bool](Test-TcpkLlmAvailable) } catch { }
    if (-not $avail) { return @{ error = 'AI agent not reachable -- configure + Test it in step 1 (Connect)'; reachable = $reach; sinks = $sinkList; il = $ilText } }

    $sys = @(
        'You are a senior application-security reviewer reading decompiled .NET CIL (IL) for ONE method.',
        'Judge whether this method contains a REAL, exploitable vulnerability, grounded in the actual opcodes.',
        'Be conservative: a mere API reference, a constant/guarded argument, or an unreachable helper is NOT a vulnerability.',
        'Weigh the listed sink APIs and whether attacker-controllable input could reach them in this method.',
        'Reply with ONLY this JSON (no prose, no code fences):',
        '{"verdict":"vulnerable|safe|uncertain","severity":"critical|high|medium|low|info","sink":"the dangerous API or none","risk":"one concise sentence","exploit":"how an attacker reaches/abuses it, or why not","fix":"one concrete remediation","lines":[{"il":"IL_XXXX","note":"why this specific line matters"}]}'
    ) -join "`n"
    $usr = "Method: $Method`nReachable (IL: public/virtual/entrypoint/has-caller): $reach`nSink APIs called: $((@($sinkList) -join ', '))`n`nDecompiled IL:`n$ilText"

    $ai = $null
    try { $ai = Invoke-TcpkLlm -System $sys -User $usr -AsJson } catch { return @{ error = "AI call failed: $($_.Exception.Message)"; reachable = $reach; sinks = $sinkList; il = $ilText } }
    return @{ method = $Method; reachable = $reach; sinks = $sinkList; il = $ilText; ai = $ai; cloud = $cloud }
}

# POST /api/agent/intercept {file, kind} -- parse an EXISTING mitmproxy (proxy) or Frida
# (hook) capture into intercept.* findings for the workbench. DISCOVERY-SAFE: it only
# parses a local capture via the ungated -FlowFile / -HookFile path -- it never launches
# or injects (the gated active capture stays a CLI operation, off the browser).
function Get-TcpkAgentInterceptReview {
    [CmdletBinding()] param([AllowEmptyString()][string]$File, [AllowEmptyString()][string]$Kind)
    if (-not "$File" -or -not (Test-Path -LiteralPath "$File" -PathType Leaf)) { return @{ error = 'capture file not found' } }
    $p = (Resolve-Path -LiteralPath "$File").Path
    $kind = if ("$Kind" -eq 'hook') { 'hook' } else { 'proxy' }
    $findings = @()
    try {
        $findings = if ($kind -eq 'hook') { Invoke-TcpkIntercept -HookFile $p } else { Invoke-TcpkIntercept -FlowFile $p }
    } catch { return @{ error = "parse failed: $($_.Exception.Message)" } }
    $rows = @(@($findings) | ForEach-Object { [ordered]@{ sev = "$($_.Severity)"; conf = "$($_.Confidence)"; rule = "$($_.RuleId)"; title = "$($_.Title)"; evidence = "$($_.Evidence)" } })
    $counts = [ordered]@{ crit = 0; high = 0; med = 0; low = 0; info = 0 }
    foreach ($r in $rows) {
        switch ("$($r.sev)".ToUpper()) { 'CRITICAL' { $counts.crit++ } 'HIGH' { $counts.high++ } 'MEDIUM' { $counts.med++ } 'LOW' { $counts.low++ } default { $counts.info++ } }
    }
    return @{ kind = $kind; count = $rows.Count; counts = $counts; findings = $rows }
}

# POST /api/agent/pcap {file} -- analyse a packet capture (.pcap/.pcapng) via the operator's
# installed tshark (Wireshark) into pcap.* findings + a bounded packet list for the workbench.
# READ-ONLY: it dissects a capture FILE; it never captures live and needs no admin or driver.
function Get-TcpkAgentPcapPayload {
    param([object[]]$Findings, [object[]]$Packets)
    $rows = @(@($Findings) | ForEach-Object { [ordered]@{ sev = "$($_.Severity)"; conf = "$($_.Confidence)"; rule = "$($_.RuleId)"; title = "$($_.Title)"; evidence = "$($_.Evidence)" } })
    $counts = [ordered]@{ crit = 0; high = 0; med = 0; low = 0; info = 0 }
    foreach ($r in $rows) { switch ("$($r.sev)".ToUpper()) { 'CRITICAL' { $counts.crit++ } 'HIGH' { $counts.high++ } 'MEDIUM' { $counts.med++ } 'LOW' { $counts.low++ } default { $counts.info++ } } }
    return @{ count = $rows.Count; counts = $counts; findings = $rows; packets = @($Packets); packetCount = @($Packets).Count }
}

# POST /api/agent/pcap {file, keylog, rsakey} -- analyse a capture, optionally decrypting TLS with
# a keylog (SSLKEYLOGFILE) and/or a server RSA private key. READ-ONLY, no admin.
function Get-TcpkAgentPcapReview {
    [CmdletBinding()] param([AllowEmptyString()][string]$File, [AllowEmptyString()][string]$Keylog, [AllowEmptyString()][string]$RsaKey)
    if (-not "$File" -or -not (Test-Path -LiteralPath "$File" -PathType Leaf)) { return @{ error = 'capture file not found' } }
    $p = (Resolve-Path -LiteralPath "$File").Path
    $tshark = Get-TcpkTshark
    if (-not $tshark) { return @{ error = 'tshark not found -- install Wireshark (it includes tshark) to analyse captures' } }
    $kl = ''; if ("$Keylog" -and (Test-Path -LiteralPath "$Keylog" -PathType Leaf)) { $kl = (Resolve-Path -LiteralPath "$Keylog").Path }
    $rk = ''; if ("$RsaKey" -and (Test-Path -LiteralPath "$RsaKey" -PathType Leaf)) { $rk = (Resolve-Path -LiteralPath "$RsaKey").Path }
    $findings = @(); $packets = @()
    try { $findings = @(Get-TcpkPcapFindings -Tshark $tshark -Pcap $p -KeylogFile $kl -RsaKeyFile $rk) } catch { return @{ error = "analysis failed: $($_.Exception.Message)" } }
    try { $packets = @(Get-TcpkPcapPackets -Tshark $tshark -Pcap $p -Max 500 -KeylogFile $kl -RsaKeyFile $rk) } catch {}
    return (Get-TcpkAgentPcapPayload -Findings $findings -Packets $packets)
}

# GET /api/agent/pcap-ifaces -- capture interfaces for the dropdown.
function Get-TcpkAgentCaptureIfaces {
    [CmdletBinding()] param()
    $out = @(); try { $out = @(Get-TcpkCaptureInterface | ForEach-Object { [ordered]@{ name = "$($_.Name)"; desc = "$($_.Desc)" } }) } catch {}
    return @{ interfaces = $out; count = $out.Count }
}

# POST /api/agent/pcap-capture {iface, seconds, filter, keylog, rsakey} -- LIVE capture via the
# operator's dumpcap (needs a capture driver + elevation), then analyse. Blocks for the duration.
function Get-TcpkAgentPcapCapture {
    [CmdletBinding()] param([AllowEmptyString()][string]$Iface, [int]$Seconds = 15, [AllowEmptyString()][string]$Filter, [AllowEmptyString()][string]$Keylog, [AllowEmptyString()][string]$RsaKey)
    if (-not "$Iface") { return @{ error = 'pick a capture interface' } }
    if ($Seconds -lt 1) { $Seconds = 1 }; if ($Seconds -gt 120) { $Seconds = 120 }
    $pcap = $null
    try { $pcap = Invoke-TcpkPcapCaptureFile -Interface "$Iface" -Seconds $Seconds -Filter "$(if ($Filter) { $Filter })" } catch { return @{ error = "capture failed: $($_.Exception.Message)" } }
    try { return (Get-TcpkAgentPcapReview -File $pcap -Keylog $Keylog -RsaKey $RsaKey) }
    finally { if ($pcap -and (Test-Path -LiteralPath $pcap)) { Remove-Item -LiteralPath $pcap -Force -ErrorAction SilentlyContinue } }
}

# Serialize findings for the workbench, redacting any credential/token left in evidence.
function Get-TcpkAgentFindingRows {
    param([object[]]$Findings)
    $rows = @(@($Findings) | ForEach-Object { [ordered]@{ sev = "$($_.Severity)"; conf = "$($_.Confidence)"; rule = "$($_.RuleId)"; title = (Get-TcpkRedact "$($_.Title)"); evidence = (Get-TcpkRedact "$($_.Evidence)") } })
    $counts = [ordered]@{ crit = 0; high = 0; med = 0; low = 0; info = 0 }
    foreach ($r in $rows) { switch ("$($r.sev)".ToUpper()) { 'CRITICAL' { $counts.crit++ } 'HIGH' { $counts.high++ } 'MEDIUM' { $counts.med++ } 'LOW' { $counts.low++ } default { $counts.info++ } } }
    return @{ count = $rows.Count; counts = $counts; findings = $rows }
}

# POST /api/agent/replay-candidates {request|pcap} -- offline id-location enumeration (ungated).
function Get-TcpkAgentReplayCandidates {
    param([AllowEmptyString()][string]$Request, [AllowEmptyString()][string]$Pcap, [AllowEmptyString()][string]$Keylog, [AllowEmptyString()][string]$RsaKey)
    try {
        if ("$Request") { $f = @(Get-TcpkRequestIdCandidates -RequestText "$Request") }
        elseif ("$Pcap") {
            if (-not (Test-Path -LiteralPath "$Pcap" -PathType Leaf)) { return @{ error = 'capture file not found' } }
            $f = @(Get-TcpkRequestIdCandidates -FromPcap (Resolve-Path -LiteralPath "$Pcap").Path -TsharkPath (Get-TcpkTshark) -KeylogFile "$Keylog" -RsaKeyFile "$RsaKey")
        } else { return @{ error = 'paste a raw HTTP request or give a pcap path' } }
    } catch { return @{ error = "parse failed: $($_.Exception.Message)" } }
    return (Get-TcpkAgentFindingRows -Findings $f)
}

# POST /api/agent/replay {request, target, confirm, unsafe, cookie} -- missing function-level authz.
function Get-TcpkAgentReplay {
    param([AllowEmptyString()][string]$Request, [AllowEmptyString()][string]$Target, [bool]$Confirm, [bool]$Unsafe, [AllowEmptyString()][string]$Cookie)
    if (-not "$Request") { return @{ error = 'paste the raw HTTP request to replay' } }
    if (-not "$Target") { return @{ error = 'affirm the target host (authorized targets only)' } }
    if (-not $Confirm) { return @{ error = 'tick confirm -- this sends a REAL request to the target' } }
    try {
        $q = @{ RequestText = "$Request"; Target = "$Target"; ConfirmActive = $true }
        if ($Unsafe) { $q.AllowUnsafeMethods = $true }
        if ("$Cookie") { $q.SessionCookieName = "$Cookie" }
        $f = @(Invoke-TcpkReplay @q)
    } catch { return @{ error = "$($_.Exception.Message)" } }
    return (Get-TcpkAgentFindingRows -Findings $f)
}

# POST /api/agent/idor {request, target, swapid, secondtoken, location, confirm, automutate}
function Get-TcpkAgentIdor {
    param([AllowEmptyString()][string]$Request, [AllowEmptyString()][string]$Target, [AllowEmptyString()][string]$SwapId, [AllowEmptyString()][string]$SecondToken, [AllowEmptyString()][string]$Location, [bool]$Confirm, [bool]$AutoMutate)
    if (-not "$Request") { return @{ error = 'paste the raw HTTP request (identity A, requesting A''s object)' } }
    if (-not "$Target") { return @{ error = 'affirm the target host' } }
    if (-not $Confirm) { return @{ error = 'tick confirm -- this sends REAL requests to the target' } }
    try {
        $q = @{ RequestText = "$Request"; Target = "$Target"; ConfirmActive = $true }
        if ("$SwapId") { $q.SwapId = "$SwapId" }
        if ("$SecondToken") { $q.SecondIdentityToken = "$SecondToken" }
        if ("$Location") { $q.Location = "$Location" }
        if ($AutoMutate) { $q.AutoMutate = $true }
        $f = @(Invoke-TcpkIdorProbe @q)
    } catch { return @{ error = "$($_.Exception.Message)" } }
    return (Get-TcpkAgentFindingRows -Findings $f)
}

# POST /api/agent/jwt-crack {token|pcap} -- offline JWT weakness + weak-secret crack.
function Get-TcpkAgentJwtCrack {
    param([AllowEmptyString()][string]$Token, [AllowEmptyString()][string]$Pcap, [AllowEmptyString()][string]$Keylog, [AllowEmptyString()][string]$RsaKey)
    try {
        $q = @{}
        if ("$Token") { $q.Token = "$Token" }
        elseif ("$Pcap") {
            if (-not (Test-Path -LiteralPath "$Pcap" -PathType Leaf)) { return @{ error = 'capture file not found' } }
            $q.Pcap = (Resolve-Path -LiteralPath "$Pcap").Path; $q.KeylogFile = "$Keylog"; $q.RsaKeyFile = "$RsaKey"
        } else { return @{ error = 'paste a JWT or give a pcap path' } }
        $f = @(Invoke-TcpkJwtCrack @q)
    } catch { return @{ error = "$($_.Exception.Message)" } }
    return (Get-TcpkAgentFindingRows -Findings $f)
}

# POST /api/agent/jwt-attack {token, target, attacks, secret, publickey, location, confirm}
function Get-TcpkAgentJwtAttack {
    param([AllowEmptyString()][string]$Token, [AllowEmptyString()][string]$Target, [AllowEmptyString()][string]$Attacks, [AllowEmptyString()][string]$Secret, [AllowEmptyString()][string]$PublicKey, [AllowEmptyString()][string]$Location, [bool]$Confirm)
    if (-not "$Token") { return @{ error = 'paste the JWT to attack' } }
    if (-not "$Target") { return @{ error = 'affirm the target endpoint URL' } }
    if (-not $Confirm) { return @{ error = 'tick confirm -- this sends REAL forged tokens to the target' } }
    try {
        $q = @{ Token = "$Token"; Target = "$Target"; ConfirmActive = $true }
        if ("$Attacks") { $q.Attacks = @("$Attacks" -split '[,\s]+' | Where-Object { $_ }) }
        if ("$Secret") { $q.Secret = "$Secret" }
        if ("$PublicKey") { $q.PublicKey = "$PublicKey" }
        if ("$Location") { $q.Location = "$Location" }
        $f = @(Invoke-TcpkJwtAttack @q)
    } catch { return @{ error = "$($_.Exception.Message)" } }
    return (Get-TcpkAgentFindingRows -Findings $f)
}

# GET /api/agent/attack-graph?job=<id> -- run Get-TcpkAttackGraph over the completed audit's
# findings. Reads findings.json from the job's output directory.
function Get-TcpkAgentAttackGraph {
    [CmdletBinding()] param([hashtable]$State, [string]$JobId)
    $entry = $null
    if ("$JobId" -and $State -and $State.Jobs.ContainsKey($JobId)) { $entry = $State.Jobs[$JobId] }
    elseif ($State -and $State.Jobs.Count) {
        foreach ($k in $State.Jobs.Keys) { if ($State.Jobs[$k].Result) { $entry = $State.Jobs[$k]; break } }
    }
    if (-not $entry -or -not $entry.OutDir) { return @{ error = 'no completed audit -- run an audit first (step 3)' } }
    $jsonPath = Join-Path $entry.OutDir 'findings.json'
    if (-not (Test-Path -LiteralPath $jsonPath)) { return @{ error = 'findings.json not found in the audit output' } }
    # Same PS 5.1 ConvertFrom-Json non-enumeration trap the WinForms graph hit: the old
    # @(pipeline) form nested the array, so $_ bound to the WHOLE set and $_.Severity
    # member-enumerated into "MEDIUM MEDIUM INFO ..." which ValidateSet then rejected.
    # Aggregated rows are expanded from findings-full.json so the path joins see each file.
    $raw = @(Read-TcpkGraphFindingRows -OutDir $entry.OutDir)
    if (-not $raw.Count) { return @{ error = 'no findings in the audit output' } }
    $findings = @(ConvertTo-TcpkFindingObject -Raw $raw)
    if (-not $findings.Count) { return @{ error = "findings.json has $($raw.Count) row(s) but none were usable (malformed Severity/Confidence)" } }
    try {
        $graphFindings = @($findings | Get-TcpkAttackGraph)
    } catch { return @{ error = "graph failed: $($_.Exception.Message)" } }
    # Recipe goals and the relational joins alike; only the diagram and no-path are not goals.
    $goals = @($graphFindings | Where-Object { "$($_.RuleId)" -like 'attackgraph.*' -and $_.RuleId -ne 'attackgraph.render' -and $_.RuleId -ne 'attackgraph.no-path' })
    $render = $graphFindings | Where-Object { $_.RuleId -eq 'attackgraph.render' } | Select-Object -First 1
    $noPath = $graphFindings | Where-Object { $_.RuleId -eq 'attackgraph.no-path' } | Select-Object -First 1
    $mermaid = ''
    if ($render) {
        $desc = "$($render.Description)"
        $m = [regex]::Match($desc, '(?s)```mermaid\r?\n(.+?)\r?\n```')
        if ($m.Success) { $mermaid = $m.Groups[1].Value }
    }
    # Findings the graph could not judge, one NOT JUDGED line per rule, outside the diagram.
    $notes = @()
    $last = @($render, $noPath | Where-Object { $_ })
    if ($last.Count) { $notes = @([regex]::Matches("$($last[0].Description)", '(?m)^NOT JUDGED: [^\r\n]+') | ForEach-Object { $_.Value }) }
    $goalRows = @($goals | ForEach-Object { [ordered]@{ sev = "$($_.Severity)"; title = "$($_.Title)"; evidence = "$($_.Evidence)"; conf = "$($_.Confidence)" } })
    $nCount = 0; $eCount = 0
    if ($render -and "$($render.Evidence)") {
        $parts = "$($render.Evidence)" -split ','
        try { $nCount = [int]($parts[0] -replace '[^\d]') } catch {}
        try { $eCount = [int]($parts[-1] -replace '[^\d]') } catch {}
    }
    return @{ goals = $goalRows; mermaid = $mermaid; noPath = [bool]$noPath; notes = $notes; count = $goals.Count; nodeCount = $nCount; edgeCount = $eCount; inputFindings = $findings.Count }
}

# GET /api/agent/llm-models -- locally-pulled ollama models (best-effort), so the Connect
# step can show what is available and hint a pull when ollama is reachable but empty.
function Get-TcpkAgentLlmModels {
    [CmdletBinding()] param()
    $models = @()
    try {
        $r = Invoke-RestMethod 'http://localhost:11434/api/tags' -TimeoutSec 5
        $models = @($r.models | ForEach-Object { "$($_.name)" } | Where-Object { $_ })
    } catch { }
    $hint = if ($models.Count) { '' } else { 'ollama is reachable but has no local model -- run:  ollama pull qwen2.5-coder:7b' }
    return @{ models = @($models); hint = $hint }
}

