# Mono.Cecil bridge: extract IL / method bodies from .NET assemblies. Cecil ships INSIDE
# the module at TCPK\lib\Cecil\ so it travels with Install-Module and every git-checkout
# install shape. The legacy sibling path (repo-root\tools\ILSpy\) is a fallback for
# operators who still have that layout on disk.
#
# Silent degradation was the old failure mode: if Cecil could not be loaded, every IL-based
# check just returned $null and the report shipped without any of the tool's flagship
# Confirmed (IL) verdicts. The audit now emits scan.incomplete-coverage HIGH via
# Add-TcpkScanSkip 'CecilMissing' when Initialize-TcpkCecil fails, so the report SAYS the
# IL prover was unavailable rather than hiding it.

$script:TcpkCecilLoaded = $false
$script:TcpkCecilMissingLogged = $false

function Initialize-TcpkCecil {
    [CmdletBinding()] param()
    if ($script:TcpkCecilLoaded) { return $true }
    $candidates = @(
        # 1. IN-MODULE (canonical). Ships inside TCPK\lib\Cecil\ so it survives Install-Module.
        (Join-Path $script:TcpkRoot 'lib\Cecil\Mono.Cecil.dll'),
        # 2. Legacy sibling: an older git checkout with the DLLs at repo-root\tools\ILSpy\.
        (Join-Path $script:TcpkRoot '..\tools\ILSpy\Mono.Cecil.dll'),
        # 3. External ILSpy installations, kept for operators who already have one.
        "$env:LOCALAPPDATA\Programs\ILSpy\Mono.Cecil.dll",
        "$env:ProgramFiles\ILSpy\Mono.Cecil.dll"
    )
    $cecil = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $cecil) {
        if (-not $script:TcpkCecilMissingLogged) {
            $script:TcpkCecilMissingLogged = $true
            try { Add-TcpkScanSkip -Kind 'CecilMissing' -ItemPath 'Mono.Cecil not found; IL-prover verdicts will not be produced' } catch { }
        }
        return $false
    }
    # Load from BYTES first, not Add-Type -Path. A byte-array assembly load performs NO file-zone
    # (Mark-of-the-Web) check, so a Cecil DLL that arrived inside a downloaded ZIP -- where Windows
    # blocks every extracted file -- still loads. Add-Type -Path on a blocked DLL throws a
    # FileLoadException ("...loaded from a network location..."), and THAT was the real, silent
    # "Unable to find type [Mono.Cecil.AssemblyDefinition]" cause on a fresh download: the type never
    # loaded, so every IL check that referenced it threw. Add-Type -Path is kept as a fallback.
    try {
        [void][System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes($cecil))
        if ([Mono.Cecil.AssemblyDefinition] -as [type]) { $script:TcpkCecilLoaded = $true; return $true }
    } catch { $script:TcpkCecilLoadError = "$($_.Exception.Message)" }
    try {
        Add-Type -Path $cecil -ErrorAction Stop
        $script:TcpkCecilLoaded = $true
        return $true
    } catch {
        # Already loaded in this session is fine.
        if ([Mono.Cecil.AssemblyDefinition] -as [type]) { $script:TcpkCecilLoaded = $true; return $true }
        $script:TcpkCecilLoadError = "$($_.Exception.Message)"
        if (-not $script:TcpkCecilMissingLogged) {
            $script:TcpkCecilMissingLogged = $true
            $hint = if ("$script:TcpkCecilLoadError" -match 'network location|HRESULT|0x80131515|blocked') {
                " (the DLL appears BLOCKED - it was downloaded; run: Get-ChildItem '$($cecil | Split-Path)' -Recurse | Unblock-File)"
            } else { '' }
            try { Add-TcpkScanSkip -Kind 'CecilMissing' -ItemPath "Mono.Cecil present but failed to load: $script:TcpkCecilLoadError$hint" } catch { }
        }
        return $false
    }
}

function Test-TcpkCecilAvailable { Initialize-TcpkCecil }

# ---------------------------------------------------------------------------
# ILSpy decompiler engine (ICSharpCode.Decompiler): produces readable C#, not
# just raw IL. Ships INSIDE the module at TCPK\lib\Decompiler\ -- the engine plus
# the System.Reflection.Metadata / Immutable / Memory facade chain a
# netstandard2.0 library needs under .NET Framework -- so detailed C# works with
# no ilspycmd install and no PATH dependency. Same bundling model as Mono.Cecil.
#
# All DLLs are byte-loaded (Mark-of-the-Web proof, like Cecil), and an
# AssemblyResolve hook hands the engine OUR bundled facade copies by simple name.
# That sidesteps the binding-redirect problem netstandard2.0-on-.NET-Framework
# otherwise hits: the engine references System.Collections.Immutable 6.0.0.0 etc.,
# the host (PowerShell 5.1 / .NET FW) does not ship it, and the resolver returns
# the copy we already loaded instead of throwing FileLoadException.
$script:TcpkDecompilerLoaded = $false
$script:TcpkDecompilerLoadError = $null
$script:TcpkDecompilerAsms = @{}
$script:TcpkDecompilerResolverAdded = $false

function Initialize-TcpkDecompilerEngine {
    [CmdletBinding()] param()
    if ($script:TcpkDecompilerLoaded) { return $true }
    $candidates = @(
        (Join-Path $script:TcpkRoot 'lib\Decompiler'),
        (Join-Path $script:TcpkRoot '..\tools\ILSpy\Decompiler')
    )
    $libDir = $candidates |
        Where-Object { Test-Path -LiteralPath (Join-Path $_ 'ICSharpCode.Decompiler.dll') } |
        Select-Object -First 1
    if (-not $libDir) {
        $script:TcpkDecompilerLoadError = 'decompiler engine not bundled (looked in TCPK\lib\Decompiler\ICSharpCode.Decompiler.dll)'
        return $false
    }
    # Byte-load every DLL in the folder; remember each by simple name for the resolver.
    foreach ($dll in @(Get-ChildItem -LiteralPath $libDir -Filter '*.dll' -File -ErrorAction SilentlyContinue)) {
        try {
            $asm = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes($dll.FullName))
            $script:TcpkDecompilerAsms[$asm.GetName().Name] = $asm
        } catch {
            # A facade the host already provides can refuse a second byte-load; the resolver
            # still covers the reference, so keep going rather than aborting the whole engine.
        }
    }
    if (-not $script:TcpkDecompilerResolverAdded) {
        # The AssemblyResolve handler MUST be a compiled .NET delegate, NOT a PowerShell
        # scriptblock. Merely entering a scriptblock sets up its execution context via
        # ScriptBlock.GetContextFromTLS -> ErrorCategoryInfo.Ellipsize -> ResourceManager.GetString,
        # which itself probes for a satellite '*.resources' assembly. That probe fires
        # AssemblyResolve again and re-enters the handler before any in-script guard can run,
        # recursing until the process stack-overflows -- observed as a hard crash mid-run when an
        # offline HTTP failure (e.g. the ExpiryProbe test) formats its error message. A pure-.NET
        # handler touches no PowerShell runtime, so it cannot re-enter that resource lookup.
        try {
            if (-not ('Tcpk.AssemblyResolver' -as [type])) {
                Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Reflection;
using System.Collections.Generic;
namespace Tcpk {
  public static class AssemblyResolver {
    // Bundled decompiler facade copies, keyed by simple assembly name (populated from PowerShell).
    public static readonly Dictionary<string, Assembly> Map =
        new Dictionary<string, Assembly>(StringComparer.OrdinalIgnoreCase);
    [ThreadStatic] private static bool _busy;   // same-thread re-entry guard
    public static Assembly Resolve(object sender, ResolveEventArgs args) {
      if (_busy) return null;
      _busy = true;
      try {
        string n = (args == null) ? null : args.Name;
        if (string.IsNullOrEmpty(n)) return null;
        int c = n.IndexOf(',');
        string simple = (c >= 0) ? n.Substring(0, c) : n;
        // We bundle no satellite resource assemblies; never try to satisfy a '.resources' request.
        if (simple.EndsWith(".resources", StringComparison.OrdinalIgnoreCase)) return null;
        Assembly asm;
        return Map.TryGetValue(simple, out asm) ? asm : null;
      } finally { _busy = false; }
    }
    public static void Register() { AppDomain.CurrentDomain.AssemblyResolve += new ResolveEventHandler(Resolve); }
  }
}
'@
            }
            # Hand the resolver our byte-loaded facade copies, then register it once.
            foreach ($kv in $script:TcpkDecompilerAsms.GetEnumerator()) { [Tcpk.AssemblyResolver]::Map[$kv.Key] = $kv.Value }
            [Tcpk.AssemblyResolver]::Register()
            $script:TcpkDecompilerResolverAdded = $true
        } catch {
            $script:TcpkDecompilerLoadError = "decompiler assembly-resolver registration failed: $($_.Exception.Message)"
        }
    }
    if ([ICSharpCode.Decompiler.CSharp.CSharpDecompiler] -as [type]) {
        $script:TcpkDecompilerLoaded = $true
        return $true
    }
    $script:TcpkDecompilerLoadError = 'ICSharpCode.Decompiler bytes loaded but CSharpDecompiler type did not resolve'
    return $false
}

function Test-TcpkDecompilerEngineAvailable { Initialize-TcpkDecompilerEngine }

# Per-run cache of decompiled C# text, keyed "resolvedPath|typeOrEmpty". A whole-module
# decompile is reused across method clicks; a type decompile is reused when toggled.
$script:TcpkCSharpCache = @{}

function Get-TcpkCSharpDecompile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Dll,
        [string]$TypeFullName
    )
    if (-not (Initialize-TcpkDecompilerEngine)) { return $null }
    if (-not (Test-Path -LiteralPath $Dll)) { return $null }
    $path = $Dll
    try { $path = (Resolve-Path -LiteralPath $Dll -ErrorAction Stop).Path } catch { }
    $key = "$path|$TypeFullName"
    if ($script:TcpkCSharpCache.ContainsKey($key)) { return $script:TcpkCSharpCache[$key] }
    $cs = $null
    try {
        $settings = New-Object -TypeName ICSharpCode.Decompiler.DecompilerSettings
        $dec = New-Object -TypeName ICSharpCode.Decompiler.CSharp.CSharpDecompiler -ArgumentList $path, $settings
        if ($TypeFullName) {
            # Cecil FullName uses '/' for a nested type; the reflection name ICSharpCode
            # expects uses '+'. Normalise so a nested type still resolves.
            $refName = $TypeFullName -replace '/', '+'
            $ftn = New-Object -TypeName ICSharpCode.Decompiler.TypeSystem.FullTypeName -ArgumentList $refName
            $cs = $dec.DecompileTypeAsString($ftn)
        } else {
            $cs = $dec.DecompileWholeModuleAsString()
        }
    } catch {
        $script:TcpkDecompilerLoadError = "$($_.Exception.Message)"
        return $null
    }
    if ($cs) { $script:TcpkCSharpCache[$key] = $cs }
    return $cs
}

function Get-TcpkDecompileTypeList {
<#
.SYNOPSIS
    The type full names in a managed assembly, for a decompiler type picker.
.DESCRIPTION
    Reads the assembly with Mono.Cecil and returns every type's FullName (nested types
    included, the '<Module>' pseudo-type excluded), sorted. A name is in the exact form
    Invoke-TcpkDecompile -Type accepts (Get-TcpkCSharpDecompile normalises '/' to '+').
    Throws for a native or unreadable file so the caller can show a clear message.
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dll)
    if (-not (Test-TcpkCecilAvailable)) { throw 'the decompiler engine (Mono.Cecil) is not available' }
    if (-not (Test-Path -LiteralPath $Dll)) { throw "assembly not found: $Dll" }
    $rp = New-Object Mono.Cecil.ReaderParameters; $rp.InMemory = $true
    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($Dll, $rp) }
    catch { throw "not a readable .NET assembly: $($_.Exception.Message)" }
    try {
        $names = New-Object System.Collections.Generic.List[string]
        foreach ($ty in $asm.MainModule.GetTypes()) {
            if ($ty.Name -eq '<Module>') { continue }
            [void]$names.Add([string]$ty.FullName)
        }
        return @($names | Sort-Object -Unique)
    } finally { if ($asm) { try { $asm.Dispose() } catch { } } }
}

function Test-TcpkIsAotBinary {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $text = Read-TcpkAllText -Path $Path
    if (-not $text) { return $false }
    if ($text.Contains('BSJB')) { return $false }
    $aotMarkers = @('System.Private.CoreLib', 'System.Runtime', '__managedcode',
                     'S_P_CoreLib', 'System.Object', 'System.String')
    $hits = 0
    foreach ($m in $aotMarkers) { if ($text.Contains($m)) { $hits++ } }
    return ($hits -ge 2)
}

# --- per-run assembly cache ---------------------------------------------------
# Verification calls Get-TcpkCallsiteUsage once PER SINK, so a single DLL with a
# multi-sink rule (e.g. command-execution: Process/ProcessStartInfo/CreateProcess/
# WinExec/ShellExecute) was re-parsed 5x. Cache the parsed AssemblyDefinition per
# path so it is read once; Clear-TcpkCecilCache disposes them at the audit boundary.
$script:TcpkCecilAsmCache = @{}

function Get-TcpkCecilAssembly {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$DllPath)
    if (-not (Initialize-TcpkCecil)) { return $null }
    if (-not (Test-Path -LiteralPath $DllPath)) { return $null }
    $key = $DllPath
    try { $key = (Resolve-Path -LiteralPath $DllPath -ErrorAction Stop).Path } catch { }
    if ($script:TcpkCecilAsmCache.ContainsKey($key)) { return $script:TcpkCecilAsmCache[$key] }
    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($key) } catch { $asm = $null }
    if ($asm) { $script:TcpkCecilAsmCache[$key] = $asm }
    return $asm
}

# Per-run caches of the interprocedural taint sets (tainted-returning methods and
# tainted fields), keyed by the same resolved path as the assembly cache (each computed
# once, reused across every sink).
$script:TcpkTaintedReturningCache = @{}
$script:TcpkTaintedFieldCache = @{}
$script:TcpkCrossAsmCache = @{}     # dir -> unioned tainted-returning FullNames of sibling DLLs

# Dispose every cached assembly and reset. Called at the audit boundary so file
# handles are released and a fresh run never reuses a stale parse.
function Clear-TcpkCecilCache {
    foreach ($a in @($script:TcpkCecilAsmCache.Values)) { try { if ($a) { $a.Dispose() } } catch { } }
    $script:TcpkCecilAsmCache = @{}
    $script:TcpkTaintedReturningCache = @{}
    $script:TcpkTaintedFieldCache = @{}
    $script:TcpkCrossAsmCache = @{}
    $script:TcpkCSharpCache = @{}
    # Load sites, assembly references and appSettings of Test-TcpkReflectionLoading (_ManagedLoad.ps1).
    $script:TcpkManagedSiteCache = @{}
    $script:TcpkManagedRefCache = @{}
    $script:TcpkManagedConfigCache = @{}
}

# The name of the parameter a short ldarg.N loads (it has no operand of its own), or ''.
function Get-TcpkIlArgName {
    param($Method, $Instruction)
    if ("$($Instruction.OpCode.Name)" -notmatch '^ldarg\.([0-3])$') { return '' }
    $i = [int]$matches[1] - [int][bool]$Method.HasThis
    if ($i -lt 0 -or $i -ge $Method.Parameters.Count) { return '' }
    return "$($Method.Parameters[$i].Name)"
}

# Find a method whose name (or a method that references a token) matches a needle,
# and return its disassembled IL as text. Returns $null if not found.
# $SymbolHint: the symbol the finding flagged (e.g. a property/method name).
function Get-TcpkMethodIl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$DllPath,
        [Parameter(Mandatory)][string]$SymbolHint,
        [string[]]$SignatureContains,   # type-name fragments that must ALL appear in param types
        [string]$CallsApi,              # regex on a CALL target (DeclaringType::Name) -- locate a method by the sink it INVOKES
        [int]$MaxMethods = 3,
        [switch]$ArgNames               # name the parameter of each ldarg.N (for a model, not for the IL provers)
    )
    if (-not (Initialize-TcpkCecil)) { return $null }
    if (-not (Test-Path -LiteralPath $DllPath)) { return $null }

    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($DllPath) } catch { return $null }

    $results = New-Object 'System.Collections.Generic.List[object]'
    try {
        foreach ($t in $asm.MainModule.GetTypes()) {
            foreach ($m in $t.Methods) {
                if (-not $m.HasBody) { continue }
                $isMatch = $false

                # 1) Match by method name (SymbolHint treated as a regex alternation, case-insensitive)
                if ($m.Name -match "(?i)$SymbolHint") { $isMatch = $true }

                # 2) Match by signature: a method whose parameter types contain ALL the
                #    given fragments (e.g. X509Chain + SslPolicyErrors = a cert callback,
                #    regardless of its name). This is the robust path for TLS findings.
                if (-not $isMatch -and $SignatureContains) {
                    $paramTypes = ($m.Parameters | ForEach-Object { $_.ParameterType.FullName }) -join ' '
                    $allPresent = $true
                    foreach ($frag in $SignatureContains) {
                        if ($paramTypes -notmatch [regex]::Escape($frag)) { $allPresent = $false; break }
                    }
                    if ($allPresent) { $isMatch = $true }
                }

                # 3) Or by an operand referencing the symbol (e.g. set_X callback assignment)
                if (-not $isMatch) {
                    foreach ($ins in $m.Body.Instructions) {
                        if ($null -ne $ins.Operand -and ($ins.Operand.ToString() -match "(?i)$SymbolHint")) {
                            $isMatch = $true; break
                        }
                    }
                }

                # 4) Or by a CALL to a sink API (the method INVOKES the dangerous API) --
                #    the robust path for generic callsites.* findings whose own method name
                #    says nothing (e.g. command-execution: find the method that calls
                #    Process::Start). Matches only call/callvirt/newobj TARGETS, so it is
                #    precise -- not any operand text.
                if (-not $isMatch -and $CallsApi) {
                    foreach ($ins in $m.Body.Instructions) {
                        if ($ins.OpCode.Name -notin 'call','callvirt','newobj') { continue }
                        $cr = $ins.Operand -as [Mono.Cecil.MethodReference]
                        if ($cr -and ("$($cr.DeclaringType.FullName)::$($cr.Name)" -match $CallsApi)) { $isMatch = $true; break }
                    }
                }
                if (-not $isMatch) { continue }

                # Prefer SMALL methods for the signature path -- the actual callback
                # lambda is tiny; skip giant async state machines that merely reference it.
                if ($SignatureContains -and $m.Body.Instructions.Count -gt 40 -and $m.Name -notmatch "(?i)$SymbolHint") { continue }

                $sb = New-Object Text.StringBuilder
                [void]$sb.AppendLine("// $($t.FullName)::$($m.Name)")
                [void]$sb.AppendLine("// returns $($m.ReturnType.Name), $($m.Body.Instructions.Count) IL instructions")
                foreach ($ins in $m.Body.Instructions) {
                    $op = $ins.OpCode.Name
                    $arg = if ($null -ne $ins.Operand) { " $($ins.Operand)" } elseif ($ArgNames) { " $(Get-TcpkIlArgName $m $ins)" } else { '' }
                    [void]$sb.AppendLine(("  {0,-12}{1}" -f $op, $arg))
                    if ($sb.Length -gt 6000) { [void]$sb.AppendLine('  ... (truncated)'); break }
                }
                $results.Add([pscustomobject]@{
                    Type = $t.FullName; Method = $m.Name; Il = $sb.ToString()
                })
                if ($results.Count -ge $MaxMethods) { break }
            }
            if ($results.Count -ge $MaxMethods) { break }
        }
    } finally {
        $asm.Dispose()
    }
    if ($results.Count -eq 0) { return $null }
    return $results
}

# Locate the TLS certificate-validation callback by signature (a method whose
# parameters include SslPolicyErrors -- the RemoteCertificateValidationCallback /
# ServerCertificateCustomValidationCallback shape), regardless of its compiler-
# generated name. Returns the IL via Get-TcpkMethodIl, or $null.
function Get-TcpkCertCallbackIl {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$DllPath)
    Get-TcpkMethodIl -DllPath $DllPath `
        -SymbolHint 'Validate|Validation|Callback|RemoteCertificate|ServerCertificate' `
        -SignatureContains @('SslPolicyErrors')
}

# Conditional-branch and comparison opcodes (Mono.Cecil OpCode.Name values,
# lowercase, including the short '.s' forms). Presence of any of these means the
# method makes a runtime decision, so it is NOT an unconditional bypass.
$script:TcpkIlConditionalOps = @(
    'brfalse','brfalse.s','brtrue','brtrue.s',
    'beq','beq.s','bge','bge.s','bge.un','bge.un.s',
    'bgt','bgt.s','bgt.un','bgt.un.s','ble','ble.s','ble.un','ble.un.s',
    'blt','blt.s','blt.un','blt.un.s','bne.un','bne.un.s','switch'
)
$script:TcpkIlCompareOps = @('ceq','cgt','cgt.un','clt','clt.un')
# Opcodes that only appear with try/catch/finally. The IL text carries no handler
# boundaries, so a handler path (catch { return true; } around return Check(c)) cannot
# be followed and the verdict stays open.
$script:TcpkIlExceptionOps = @('leave','leave.s','endfinally','endfilter','throw','rethrow')
# Calls that can sit in an accept-all callback without deciding anything: console,
# debug and trace output, string building and the usual logging libraries. Any other
# call may reject the certificate by throwing, so it keeps the verdict open.
$script:TcpkIlBenignCallRx = '^((System\.Console|System\.Diagnostics\.(Debug|Trace|TraceSource)|System\.String|System\.Text\.StringBuilder|System\.Runtime\.CompilerServices\.DefaultInterpolatedStringHandler|System\.Object|System\.Enum|System\.ValueType)::|System\.Array::Empty|(Microsoft\.Extensions\.Logging|NLog|Serilog|log4net)\.[\w\./`]+::|System\.Security\.Cryptography\.X509Certificates\.X509Certificate2?::(get_(Subject|Issuer|Thumbprint|SerialNumber|NotAfter|NotBefore|FriendlyName)|GetCertHashString|GetSerialNumberString|GetName|GetIssuerName|ToString)$)'

# Deterministic Phase-2 verdict on a cert-validation callback's IL.
# Input is the IL text produced by Get-TcpkMethodIl or Get-TcpkTlsCallbackVerdicts
# (header lines prefixed with //, one instruction per line). Renders
# 'unconditional-true' ONLY when the body provably cannot return false: it returns
# Boolean, runs as one straight line (no conditional branch, comparison or exception
# handling), every ret returns the constant 1 itself (directly or through the
# debug-build stloc/br.s/ldloc shuffle), and the only calls are ones that cannot reject
# the certificate. A ldc.i4.1 that is a call argument and a ret that returns a call
# result is not proof. Never throws.
#
# This is the bytecode proof that turns a tls-bypass.* / callsites.* finding from
# Inferred to Confirmed: e.g. `(sender,cert,chain,errors) => true` compiles to
# `ldc.i4.1 ; ret`, which provably accepts every certificate.
function Test-TcpkIlReturnsTrueUnconditionally {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Il)

    $isBool    = $false
    $hasRet    = $false
    $hasOne    = $false
    $hasZero   = $false
    $truncated = $false
    $branchOp  = $null
    $compareOp = $null
    $excOp     = $null
    $ops       = New-Object System.Collections.Generic.List[string]
    $body      = New-Object System.Collections.Generic.List[object]

    foreach ($raw in ($Il -split "`r?`n")) {
        $line = $raw.Trim()
        if ($line.Length -eq 0) { continue }
        if ($line.StartsWith('//')) {
            if ($line -match 'returns\s+Boolean\b') { $isBool = $true }
            continue
        }
        if ($line.StartsWith('...')) { $truncated = $true; continue }
        $tok = $line -split '\s+', 2
        $op  = $tok[0].ToLowerInvariant()
        $arg = if ($tok.Count -gt 1) { $tok[1].Trim() } else { '' }
        if ($op -eq 'nop') { continue }
        $ops.Add($op)

        $one = $false
        switch ($op) {
            'ret'      { $hasRet  = $true }
            'ldc.i4.1' { $hasOne  = $true; $one = $true }
            'ldc.i4.0' { $hasZero = $true }
            { $_ -eq 'ldc.i4' -or $_ -eq 'ldc.i4.s' } {
                if ($arg -match '^-?\d+') {
                    $n = [int]$matches[0]
                    if     ($n -eq 1) { $hasOne  = $true; $one = $true }
                    elseif ($n -eq 0) { $hasZero = $true }
                }
            }
        }
        $body.Add([pscustomobject]@{ Op = $op; Arg = $arg; One = $one; Text = ("$op $arg".Trim() -replace '\s+', ' ') })
        if (-not $branchOp  -and $script:TcpkIlConditionalOps -contains $op) { $branchOp  = $op }
        if (-not $compareOp -and $script:TcpkIlCompareOps     -contains $op) { $compareOp = $op }
        if (-not $excOp     -and $script:TcpkIlExceptionOps   -contains $op) { $excOp     = $op }
    }

    $verdict = 'inconclusive'
    $reason  = 'could not prove the return value from the IL.'
    if (-not $isBool) {
        $verdict = 'not-bool'
        $reason  = 'method does not return Boolean; not a cert-validation callback shape this prover handles.'
    }
    elseif ($branchOp) {
        $verdict = 'conditional'
        $reason  = "contains conditional branch '$branchOp'; validation is customized, not an unconditional bypass."
    }
    elseif ($compareOp) {
        $verdict = 'conditional'
        $reason  = "contains comparison '$compareOp'; the result depends on a runtime check, not an unconditional true."
    }
    elseif ($hasZero) {
        $verdict = 'returns-false-possible'
        $reason  = 'loads constant 0 (false) on some path; cannot prove it always returns true.'
    }
    elseif ($truncated) {
        $reason = 'the IL listing was truncated, so the whole body could not be checked.'
    }
    elseif ($excOp) {
        $reason = "uses exception handling ('$excOp'); a handler path can return a different value than the straight-line code."
    }
    elseif ($hasOne -and $hasRet) {
        $gap = Get-TcpkIlStraightLineTrueGap -Body $body
        if ($gap) {
            $reason = $gap
        } else {
            $verdict = 'unconditional-true'
            $reason  = 'body returns constant 1 (true) on its only path, with no conditional branch, comparison or call that could reject: the callback accepts every certificate unconditionally.'
        }
    }

    [pscustomobject]@{
        Verdict    = $verdict
        Reason     = $reason
        IsBool     = $isBool
        HasReturn  = $hasRet
        LoadsTrue  = $hasOne
        LoadsFalse = $hasZero
        BranchOp   = $branchOp
        CompareOp  = $compareOp
        Opcodes    = ($ops -join ' ')
    }
}

# For a branch-free body (parsed by Test-TcpkIlReturnsTrueUnconditionally), say why it
# is NOT proven to return the constant true, or '' when it is. Checks that every br
# falls through to the next instruction, that each ret returns ldc.i4.1 itself, and that
# no call can reject the certificate by throwing.
function Get-TcpkIlStraightLineTrueGap {
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Body)

    $n = $Body.Count
    for ($i = 0; $i -lt $n; $i++) {
        $e = $Body[$i]
        if ($e.Op -eq 'br' -or $e.Op -eq 'br.s') {
            # Cecil prints the target as 'IL_0012: ldloc.0'. A bare label (hand-written
            # listing) cannot be checked and is taken as the next instruction.
            if ($e.Arg -match '^IL_[0-9A-Fa-f]+:\s*(.+)$') {
                $want = ($matches[1].Trim() -replace '\s+', ' ')
                if ($i + 1 -ge $n -or $Body[$i + 1].Text -ne $want) {
                    return "jumps over code ('$($e.Text)'), so the body is not one straight line."
                }
            }
        }
        if ($e.Op -in 'jmp','calli') { return "uses '$($e.Op)', which this prover does not follow." }
    }

    $rets = 0
    for ($i = 0; $i -lt $n; $i++) {
        if ($Body[$i].Op -ne 'ret') { continue }
        $rets++
        $p = $i - 1
        $ok = $false
        if ($p -ge 0 -and $Body[$p].One) { $ok = $true }
        elseif ($p -ge 0 -and $Body[$p].Op -match '^ldloc(\.[0-3]|\.s)?$') {
            $slot = Get-TcpkIlTextLocalSlot $Body[$p]
            $p--
            if ($p -ge 0 -and ($Body[$p].Op -eq 'br' -or $Body[$p].Op -eq 'br.s')) { $p-- }
            if ($p -ge 1 -and $Body[$p].Op -match '^stloc(\.[0-3]|\.s)?$' -and
                (Get-TcpkIlTextLocalSlot $Body[$p]) -eq $slot -and $Body[$p - 1].One) { $ok = $true }
        }
        if (-not $ok) {
            $src = if ($i -ge 1) { $Body[$i - 1].Text } else { '(nothing)' }
            return "the value returned is not the constant true (ret follows '$src'), so the result can come from a call or argument."
        }
    }
    if ($rets -eq 0) { return 'no ret found.' }

    foreach ($e in $Body) {
        if ($e.Op -notin 'call','callvirt','newobj') { continue }
        $callee = ''
        if ($e.Arg -match '^\S+\s+(\S+?::[^\s\(]+)\(') { $callee = $matches[1] }
        if (-not $callee -or $callee -notmatch $script:TcpkIlBenignCallRx) {
            $shown = if ($callee) { $callee } else { $e.Arg }
            return "calls $shown, which can reject the certificate by throwing; the IL does not prove every certificate is accepted."
        }
    }
    return ''
}

# Local slot named by an ldloc/stloc line in IL text: 'ldloc.0' and 'ldloc.s V_0' both
# give 'V_0'.
function Get-TcpkIlTextLocalSlot {
    param($Entry)
    if ($Entry.Op -match '^(ld|st)loc\.([0-3])$') { return "V_$($matches[2])" }
    return "$($Entry.Arg)"
}

# Scan every method body in an assembly for a call / callvirt / newobj instruction
# whose target references $TypeFragment (matched, case-insensitively, against the
# target method's declaring-type full name) and, optionally, $MethodName. This is
# the deterministic Phase-2 proof that a dangerous API is actually INVOKED, not
# merely present as a string in the binary (which is all a substring scan shows).
# Returns a list of @{ Type; Method; Op; Target } call sites, or $null.
function Get-TcpkCallSites {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$DllPath,
        [Parameter(Mandatory)][string]$TypeFragment,
        [string]$MethodName,
        [int]$Max = 20
    )
    if (-not (Initialize-TcpkCecil)) { return $null }
    if (-not (Test-Path -LiteralPath $DllPath)) { return $null }

    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($DllPath) } catch { return $null }

    $callOps  = @('call','callvirt','newobj')
    $typeRx   = "(?i)$([regex]::Escape($TypeFragment))"
    $methodRx = if ($MethodName) { "(?i)$([regex]::Escape($MethodName))" } else { $null }
    $results  = New-Object 'System.Collections.Generic.List[object]'
    try {
        foreach ($t in $asm.MainModule.GetTypes()) {
            foreach ($m in $t.Methods) {
                if (-not $m.HasBody) { continue }
                foreach ($ins in $m.Body.Instructions) {
                    if ($callOps -notcontains $ins.OpCode.Name) { continue }
                    $mref = $ins.Operand -as [Mono.Cecil.MethodReference]
                    if ($null -eq $mref) { continue }
                    $declType = $mref.DeclaringType.FullName
                    if ($declType -notmatch $typeRx) { continue }
                    if ($methodRx -and ($mref.Name -notmatch $methodRx)) { continue }
                    $results.Add([pscustomobject]@{
                        Type   = $t.FullName
                        Method = $m.Name
                        Op     = $ins.OpCode.Name
                        Target = "$declType::$($mref.Name)"
                    })
                    if ($results.Count -ge $Max) { break }
                }
                if ($results.Count -ge $Max) { break }
            }
            if ($results.Count -ge $Max) { break }
        }
    } finally {
        if ($asm) { $asm.Dispose() }
    }
    if ($results.Count -eq 0) { return $null }
    return $results
}

# Deterministic, shape-based TLS certificate-validation-bypass detector. Scans every
# method of an assembly for the REAL callback shape - a method that returns Boolean AND
# has a System.Net.Security.SslPolicyErrors parameter (the RemoteCertificate/
# ServerCertificateCustomValidationCallback delegate signature) - builds its IL and runs
# Test-TcpkIlReturnsTrueUnconditionally. Also flags the BCL accept-all validator
# (HttpClientHandler.DangerousAcceptAnyServerCertificateValidator). Finds the callback
# wherever it lives (incl. sibling assemblies / compiler lambdas), which name-only
# heuristics miss. Returns @() if Cecil is unavailable.
#
# Each result is a rich location record so the analyst can jump straight to it in
# ILSpy / dnSpy (no guessing which assembly, no searching for un-typeable lambda names):
#   File       - the assembly file the callback actually lives in
#   Assembly   - module name
#   Namespace  - declaring namespace (or '(global namespace)')
#   Type       - declaring type full name (incl. nested '/' for display classes)
#   Method     - method name (may be a compiler lambda like '<Connect>b__5_0')
#   Signature  - readable signature: 'Boolean Name(Object, X509Chain, SslPolicyErrors)'
#   Token      - metadata token, e.g. 0x06000123 (dnSpy: Ctrl+D, paste to navigate)
#   Enclosing  - for a lambda, the user-written method it was declared in (searchable)
#   Kind       - 'unconditional-true' or 'dangerous-accept'
#   Reason     - the IL-proof explanation
#   Il         - the disassembled method body (the proof)
#   AssignedAt - list of 'Type::Method' sites that wire the callback up (ldftn/newobj)
function Get-TcpkTlsCallbackVerdicts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$DllPath)
    if (-not (Initialize-TcpkCecil)) { return @() }
    if (-not (Test-Path -LiteralPath $DllPath)) { return @() }
    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($DllPath) } catch { return @() }

    $fileName = Split-Path -Leaf $DllPath
    $hits = New-Object 'System.Collections.Generic.List[object]'   # interim: holds Cecil refs

    try {
        # Flatten all methods once (reused for the assignment-site pass below).
        $allMethods = New-Object 'System.Collections.Generic.List[object]'
        foreach ($t in $asm.MainModule.GetTypes()) {
            foreach ($m in $t.Methods) { $allMethods.Add([pscustomobject]@{ T = $t; M = $m }) }
        }

        foreach ($pair in $allMethods) {
            $t = $pair.T; $m = $pair.M
            if (-not $m.HasBody) { continue }

            # (1) BCL accept-all validator assigned anywhere in the body
            $dangerous = $false
            foreach ($ins in $m.Body.Instructions) {
                if ("$($ins.Operand)" -match 'DangerousAcceptAnyServerCertificateValidator') { $dangerous = $true; break }
            }
            if ($dangerous) {
                $hits.Add([pscustomobject]@{ Def = $m; Type = $t; Kind = 'dangerous-accept'
                    Reason = 'assigns HttpClientHandler.DangerousAcceptAnyServerCertificateValidator (accepts every server certificate).'
                    Il = $null })
            }

            # (2) real callback shape: returns Boolean AND takes an SslPolicyErrors arg
            $hasSpe = $false
            foreach ($p in $m.Parameters) { if ("$($p.ParameterType.FullName)" -match 'SslPolicyErrors') { $hasSpe = $true; break } }
            if ("$($m.ReturnType.FullName)" -eq 'System.Boolean' -and $hasSpe) {
                $lines  = New-Object 'System.Collections.Generic.List[string]'
                $ilBody = New-Object 'System.Collections.Generic.List[string]'
                $lines.Add("// $($t.FullName)::$($m.Name)")
                $lines.Add("// returns $($m.ReturnType.Name)")
                foreach ($ins in $m.Body.Instructions) {
                    $txt = ("{0} {1}" -f $ins.OpCode.Name, "$($ins.Operand)").TrimEnd()
                    $lines.Add($txt); $ilBody.Add($txt)
                }
                $verdict = Test-TcpkIlReturnsTrueUnconditionally -Il ($lines -join "`n")
                if ($verdict.Verdict -eq 'unconditional-true') {
                    $hits.Add([pscustomobject]@{ Def = $m; Type = $t; Kind = 'unconditional-true'
                        Reason = $verdict.Reason; Il = ($ilBody -join "`n") })
                }
            }
        }

        # Assignment-site pass: find where each flagged callback is wired up (loaded as a
        # function pointer / passed to a delegate ctor / assigned via a set_ accessor).
        # This is the line of code the analyst is usually hunting for.
        $assignMap = @{}
        foreach ($h in $hits) { $assignMap[$h.Def.FullName] = (New-Object 'System.Collections.Generic.List[string]') }
        if ($assignMap.Count -gt 0) {
            $refOps = @('ldftn','ldvirtftn','newobj','call','callvirt')
            foreach ($pair in $allMethods) {
                $cm = $pair.M
                if (-not $cm.HasBody) { continue }
                foreach ($ins in $cm.Body.Instructions) {
                    if ($refOps -notcontains $ins.OpCode.Name) { continue }
                    $mref = $ins.Operand -as [Mono.Cecil.MethodReference]
                    if ($null -eq $mref) { continue }
                    if ($assignMap.ContainsKey($mref.FullName)) {
                        $site = "$($pair.T.FullName)::$($cm.Name)"
                        if (-not $assignMap[$mref.FullName].Contains($site)) { $assignMap[$mref.FullName].Add($site) }
                    }
                }
            }
        }

        # Materialize to plain strings (safe to use after Dispose).
        $out = New-Object 'System.Collections.Generic.List[object]'
        foreach ($h in $hits) {
            $m = $h.Def; $t = $h.Type
            $ns  = if ($t.Namespace) { $t.Namespace } else { '(global namespace)' }
            $ps  = ($m.Parameters | ForEach-Object { $_.ParameterType.Name }) -join ', '
            $sig = "$($m.ReturnType.Name) $($m.Name)($ps)"
            $tok = '0x{0:X8}' -f $m.MetadataToken.ToInt32()
            $enclosing = if ($m.Name -match '^<([^>]+)>') { $matches[1] } else { $null }
            $assigned = if ($assignMap.ContainsKey($m.FullName)) { $assignMap[$m.FullName].ToArray() } else { @() }
            $out.Add([pscustomobject]@{
                File       = $fileName
                Assembly   = $asm.MainModule.Name
                Namespace  = $ns
                Type       = $t.FullName
                Method     = $m.Name
                Signature  = $sig
                Token      = $tok
                Enclosing  = $enclosing
                Kind       = $h.Kind
                Reason     = $h.Reason
                Il         = $h.Il
                AssignedAt = $assigned
            })
        }
        return $out.ToArray()
    } finally {
        if ($asm) { $asm.Dispose() }
    }
}

# Return the Int32 a constant-int load (ldc.i4*) pushes, or $null if the instruction is
# not a constant int. Handles the packed forms (ldc.i4.0..8, ldc.i4.m1) and the operand
# forms (ldc.i4, ldc.i4.s). Used to read the concrete enum/bool argument fed to a setter.
function Get-TcpkIlI4Value {
    param($Ins)
    if ($null -eq $Ins) { return $null }
    switch ($Ins.OpCode.Name) {
        'ldc.i4.0'  { return 0 }
        'ldc.i4.1'  { return 1 }
        'ldc.i4.2'  { return 2 }
        'ldc.i4.3'  { return 3 }
        'ldc.i4.4'  { return 4 }
        'ldc.i4.5'  { return 5 }
        'ldc.i4.6'  { return 6 }
        'ldc.i4.7'  { return 7 }
        'ldc.i4.8'  { return 8 }
        'ldc.i4.m1' { return -1 }
        'ldc.i4'    { try { return [int]$Ins.Operand } catch { return $null } }
        'ldc.i4.s'  { try { return [int]$Ins.Operand } catch { return $null } }
        default     { return $null }
    }
}

# Deterministic XXE detection from IL. A text scan sees the setter/type NAME but not the
# argument VALUE, so it cannot tell DtdProcessing.Parse (unsafe) from Prohibit/Ignore
# (safe), nor a real XmlResolver from the null-resolver mitigation. This reads the constant
# fed to each dangerous System.Xml setter and only reports a PROVEN-unsafe construct:
#   set_DtdProcessing(2 = Parse)   set_ProhibitDtd(0 = false)   set_XmlResolver(newobj resolver)
# The value argument of a 1-arg instance setter is the value-producing instruction right
# before the call (this is pushed first, the argument last), skipping nop. Returns one
# verdict per proven construct, materialized to plain strings so results survive Dispose.
function Get-TcpkXxeVerdicts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$DllPath)
    if (-not (Initialize-TcpkCecil)) { return @() }
    if (-not (Test-Path -LiteralPath $DllPath)) { return @() }
    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($DllPath) } catch { return @() }

    $fileName = Split-Path -Leaf $DllPath
    $hits = New-Object 'System.Collections.Generic.List[object]'   # interim: holds Cecil refs

    try {
        foreach ($t in $asm.MainModule.GetTypes()) {
            foreach ($m in $t.Methods) {
                if (-not $m.HasBody) { continue }
                foreach ($ins in $m.Body.Instructions) {
                    $opn = $ins.OpCode.Name
                    if ($opn -ne 'call' -and $opn -ne 'callvirt') { continue }
                    $mref = $ins.Operand -as [Mono.Cecil.MethodReference]
                    if ($null -eq $mref) { continue }
                    $sink = $mref.Name
                    if ($sink -ne 'set_DtdProcessing' -and $sink -ne 'set_XmlResolver' -and $sink -ne 'set_ProhibitDtd') { continue }
                    $declFull = "$($mref.DeclaringType.FullName)"
                    if ($declFull -notmatch '^System\.Xml\.') { continue }

                    # Value argument = value-producing instruction immediately before the call.
                    $arg = $ins.Previous
                    while ($arg -and $arg.OpCode.Name -eq 'nop') { $arg = $arg.Previous }
                    if ($null -eq $arg) { continue }

                    $kind = $null; $reason = $null
                    if ($sink -eq 'set_DtdProcessing') {
                        # DtdProcessing enum: Prohibit=0, Ignore=1, Parse=2. Only Parse is unsafe.
                        if ((Get-TcpkIlI4Value $arg) -eq 2) {
                            $kind = 'dtd-processing-parse'
                            $reason = "$declFull.DtdProcessing is set to Parse (ldc.i4.2): DTD processing is enabled."
                        }
                    } elseif ($sink -eq 'set_ProhibitDtd') {
                        # Legacy XmlReaderSettings/XmlTextReader.ProhibitDtd: false (0) allows DTDs.
                        if ((Get-TcpkIlI4Value $arg) -eq 0) {
                            $kind = 'prohibitdtd-false'
                            $reason = "$declFull.ProhibitDtd is set to false (ldc.i4.0): DTD processing is enabled."
                        }
                    } elseif ($sink -eq 'set_XmlResolver') {
                        # A non-null resolver enables external entity fetch. Setting it to null
                        # (ldnull) is the mitigation, not a finding. XmlSecureResolver is also a
                        # mitigation wrapper, so exclude it.
                        if ($arg.OpCode.Name -eq 'newobj') {
                            $ctor = $arg.Operand -as [Mono.Cecil.MethodReference]
                            $rt = if ($ctor) { "$($ctor.DeclaringType.FullName)" } else { '' }
                            if ($rt -match '(XmlUrlResolver|XmlPreloadedResolver)' -or ($rt -match 'XmlResolver' -and $rt -notmatch 'XmlSecureResolver')) {
                                $kind = 'external-xml-resolver'
                                $reason = "$declFull.XmlResolver is assigned a non-null $($ctor.DeclaringType.Name): external entity resolution is enabled."
                            }
                        }
                    }
                    if (-not $kind) { continue }

                    # IL proof snippet: up to 4 instructions ending at the sink call.
                    $back = New-Object 'System.Collections.Generic.List[object]'
                    $p = $ins; $c = 0
                    while ($p -and $c -lt 4) { $back.Insert(0, $p); $p = $p.Previous; $c++ }
                    $snip = New-Object 'System.Collections.Generic.List[string]'
                    foreach ($bi in $back) {
                        $bo = if ($null -ne $bi.Operand) { " $($bi.Operand)" } else { '' }
                        $snip.Add(("  {0,-12}{1}" -f $bi.OpCode.Name, $bo))
                    }
                    $hits.Add([pscustomobject]@{ Type = $t; Method = $m; Kind = $kind; Reason = $reason; Il = ($snip -join "`n") })
                }
            }
        }

        # Per-method escalation: a single method that BOTH enables DTD and assigns a non-null
        # resolver has a full external-entity read primitive (file disclosure / SSRF) on the
        # same parser -> CRITICAL. Either alone is HIGH. Keyed per method, not per type, so a
        # DTD-enabling method and a separate resolver-setting method do not cross-escalate.
        $methFlags = @{}
        foreach ($h in $hits) {
            $mk = "$($h.Type.FullName)::$($h.Method.Name)"
            if (-not $methFlags.ContainsKey($mk)) { $methFlags[$mk] = [pscustomobject]@{ Dtd = $false; Resolver = $false } }
            if ($h.Kind -eq 'dtd-processing-parse' -or $h.Kind -eq 'prohibitdtd-false') { $methFlags[$mk].Dtd = $true }
            if ($h.Kind -eq 'external-xml-resolver') { $methFlags[$mk].Resolver = $true }
        }

        # Materialize to plain strings (safe after Dispose).
        $out = New-Object 'System.Collections.Generic.List[object]'
        foreach ($h in $hits) {
            $t = $h.Type; $m = $h.Method
            $mk = "$($t.FullName)::$($m.Name)"
            $sev = if ($methFlags[$mk].Dtd -and $methFlags[$mk].Resolver) { 'CRITICAL' } else { 'HIGH' }
            $ns  = if ($t.Namespace) { $t.Namespace } else { '(global namespace)' }
            $tok = '0x{0:X8}' -f $m.MetadataToken.ToInt32()
            $out.Add([pscustomobject]@{
                File      = $fileName
                Assembly  = $asm.MainModule.Name
                Namespace = $ns
                Type      = $t.FullName
                Method    = $m.Name
                Token     = $tok
                Kind      = $h.Kind
                Reason    = $h.Reason
                Severity  = $sev
                Il        = $h.Il
            })
        }
        return $out.ToArray()
    } finally {
        if ($asm) { $asm.Dispose() }
    }
}

# Deterministic weak-crypto detection from IL. Like Get-TcpkXxeVerdicts, this reads the
# actual construction / constant argument rather than a source-string NAME (which rarely
# survives C# compilation), and proves:
#   * weak algorithm  -- newobj of a broken cipher/hash provider, or a Create() /
#     CryptoConfig.CreateFromName(constant) factory that names one (DES/3DES/RC2/RC4/MD5/SHA1/RIPEMD160).
#   * ecb-mode        -- set_Mode(CipherMode.ECB = 2), read as a constant.
#   * hardcoded key/IV -- set_Key / set_IV whose value is a byte[] literal (InitializeArray
#     / stelem), a zero-filled new byte[N], or Encoding.GetBytes("literal") -- a shipped key.
# One verdict per proven construct, materialized to plain strings so results survive Dispose.
function Get-TcpkCryptoVerdicts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$DllPath)
    if (-not (Initialize-TcpkCecil)) { return @() }
    if (-not (Test-Path -LiteralPath $DllPath)) { return @() }
    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($DllPath) } catch { return @() }
    $fileName = Split-Path -Leaf $DllPath
    $out = New-Object 'System.Collections.Generic.List[object]'

    $weak = @{
        'DES'       = @{ k = 'weak-cipher'; s = 'MEDIUM'; n = 'DES (56-bit, brute-forceable)' }
        'TripleDES' = @{ k = 'weak-cipher'; s = 'LOW';    n = 'TripleDES/3DES (deprecated; 64-bit block -> Sweet32)' }
        'RC2'       = @{ k = 'weak-cipher'; s = 'MEDIUM'; n = 'RC2 (broken block cipher)' }
        'RC4'       = @{ k = 'weak-cipher'; s = 'MEDIUM'; n = 'RC4 (broken stream cipher)' }
        'MD5'       = @{ k = 'weak-hash';   s = 'LOW';    n = 'MD5 (collisions; unsafe for integrity/signing)' }
        'SHA1'      = @{ k = 'weak-hash';   s = 'LOW';    n = 'SHA-1 (collisions; unsafe for signing)' }
        'RIPEMD160' = @{ k = 'weak-hash';   s = 'LOW';    n = 'RIPEMD-160 (obsolete)' }
    }
    # Map a crypto type/name string to a weak-algorithm key (TripleDES before DES).
    $algKey = {
        param($nm)
        if ($nm -match '(?i)(TripleDES|3DES)')            { return 'TripleDES' }
        if ($nm -match '(?i)\bDES\b' -or $nm -match '(?i)DESCryptoServiceProvider|DESCng') { return 'DES' }
        if ($nm -match '(?i)\bRC2\b')                     { return 'RC2' }
        if ($nm -match '(?i)\b(RC4|ARC4|ARCFOUR)\b')      { return 'RC4' }
        if ($nm -match '(?i)MD5')                         { return 'MD5' }
        if ($nm -match '(?i)SHA-?1\b|SHA1(Managed|Cng|CryptoServiceProvider)?') { return 'SHA1' }
        if ($nm -match '(?i)RIPEMD')                      { return 'RIPEMD160' }
        return $null
    }

    try {
        foreach ($t in $asm.MainModule.GetTypes()) {
            foreach ($m in $t.Methods) {
                if (-not $m.HasBody) { continue }
                $instrs = @($m.Body.Instructions)
                for ($i = 0; $i -lt $instrs.Count; $i++) {
                    $ins = $instrs[$i]; $opn = $ins.OpCode.Name
                    $kind = $null; $sev = $null; $reason = $null

                    if ($opn -eq 'newobj') {
                        $ctor = $ins.Operand -as [Mono.Cecil.MethodReference]
                        if ($ctor) {
                            $dt = "$($ctor.DeclaringType.FullName)"
                            if ($dt -match '(?i)Cryptography|Crypto') {
                                $ak = & $algKey $dt
                                if ($ak -and $weak.ContainsKey($ak)) {
                                    $kind = $weak[$ak].k; $sev = $weak[$ak].s
                                    $reason = "Constructs $($weak[$ak].n) [newobj $($ctor.DeclaringType.Name)]."
                                }
                            }
                            if (-not $kind -and $dt -match '(?i)X509Certificate2') {
                                # The keyStorageFlags arg is a constant; Exportable is the 0x04 bit. Scan the
                                # ctor arg loads (a plain flag is one ldc; a combo is ldc ... ldc ... or).
                                $a = $ins.Previous; $c = 0
                                while ($a -and $c -lt 8) {
                                    $iv = Get-TcpkIlI4Value $a
                                    if ($null -ne $iv -and ($iv -band 4)) {
                                        $kind = 'cert-exportable-key'; $sev = 'MEDIUM'
                                        $reason = "X509Certificate2 constructed with X509KeyStorageFlags.Exportable (0x04 bit set, ldc.i4.$iv): any local process can call PrivateKey.ExportParameters(true) or ExportPkcs8PrivateKey and extract the private key."
                                        break
                                    }
                                    if ($a.OpCode.Name -eq 'newobj') { break }
                                    $a = $a.Previous; $c++
                                }
                            }
                        }
                    }
                    elseif ($opn -eq 'call' -or $opn -eq 'callvirt') {
                        $mref = $ins.Operand -as [Mono.Cecil.MethodReference]
                        if ($mref) {
                            $mn = "$($mref.Name)"; $dt = "$($mref.DeclaringType.FullName)"
                            if (($mn -eq 'Create' -or $mn -eq 'CreateFromName') -and $dt -match '(?i)System\.Security\.Cryptography') {
                                $ak = & $algKey $dt
                                if (-not $ak) {
                                    $a = $ins.Previous; while ($a -and $a.OpCode.Name -eq 'nop') { $a = $a.Previous }
                                    if ($a -and $a.OpCode.Name -eq 'ldstr') { $ak = & $algKey "$($a.Operand)" }
                                }
                                if ($ak -and $weak.ContainsKey($ak)) {
                                    $kind = $weak[$ak].k; $sev = $weak[$ak].s
                                    $reason = "Factory constructs $($weak[$ak].n) [$($mref.DeclaringType.Name).$mn]."
                                }
                            }
                            elseif ($mn -eq 'set_Mode' -and $dt -match '(?i)Cryptography') {
                                $a = $ins.Previous; while ($a -and $a.OpCode.Name -eq 'nop') { $a = $a.Previous }
                                if ((Get-TcpkIlI4Value $a) -eq 2) {
                                    $kind = 'ecb-mode'; $sev = 'MEDIUM'
                                    $reason = "CipherMode.ECB (ldc.i4.2) set on $($mref.DeclaringType.Name): identical plaintext blocks yield identical ciphertext (pattern leak)."
                                }
                            }
                            elseif (($mn -eq 'set_Key' -or $mn -eq 'set_IV') -and $dt -match '(?i)Cryptography') {
                                $a = $ins.Previous; while ($a -and $a.OpCode.Name -eq 'nop') { $a = $a.Previous }
                                $src = $null
                                if ($a) {
                                    $an = $a.OpCode.Name
                                    if ($an -eq 'call' -or $an -eq 'callvirt') {
                                        $cr = $a.Operand -as [Mono.Cecil.MethodReference]
                                        if ($cr -and "$($cr.Name)" -eq 'InitializeArray') { $src = 'an inline byte[] literal' }
                                        elseif ($cr -and "$($cr.Name)" -eq 'GetBytes' -and $a.Previous -and $a.Previous.OpCode.Name -eq 'ldstr') { $src = 'a string literal via Encoding.GetBytes' }
                                    }
                                    elseif ($an -eq 'stelem.i1') { $src = 'an inline byte[] literal' }
                                    elseif ($an -eq 'newarr') { $et = $a.Operand -as [Mono.Cecil.TypeReference]; if ($et -and "$($et.FullName)" -eq 'System.Byte') { $src = 'a zero-filled byte[] (static/all-zero value)' } }
                                }
                                if ($src) {
                                    $what = if ($mn -eq 'set_Key') { 'key' } else { 'IV' }
                                    $kind = "hardcoded-$what"; $sev = if ($mn -eq 'set_Key') { 'HIGH' } else { 'MEDIUM' }
                                    $reason = "Symmetric $what assigned from $src on $($mref.DeclaringType.Name): the $what is baked into the binary (every install shares it)."
                                }
                            }
                            elseif (($mn -eq 'Protect' -or $mn -eq 'Unprotect') -and $dt -match '(?i)ProtectedData') {
                                # DPAPI scope is the last argument, so the value loaded right before the call is it. CurrentUser = 0.
                                $a = $ins.Previous; while ($a -and $a.OpCode.Name -eq 'nop') { $a = $a.Previous }
                                if ((Get-TcpkIlI4Value $a) -eq 0) {
                                    $kind = 'dpapi-currentuser-scope'; $sev = 'MEDIUM'
                                    $reason = "ProtectedData.$mn called with DataProtectionScope.CurrentUser (ldc.i4.0): any process running as the same user can call Unprotect and recover the data."
                                }
                            }
                            else {
                                # Private-key export whose result is passed straight to a file-write sink.
                                # Only the inline shape is provable here: the export return is on the stack
                                # and the very next call consumes it. A store-to-local in between is not
                                # traced, so that looser case stays the Inferred text rule.
                                $isExp = $false
                                if ($mn -in @('ExportPkcs8PrivateKey', 'ExportEncryptedPkcs8PrivateKey', 'ExportRSAPrivateKey', 'ExportECPrivateKey', 'ExportPkcs8PrivateKeyPem', 'ExportRSAPrivateKeyPem', 'ExportECPrivateKeyPem', 'ExportCspBlob')) {
                                    $isExp = $true
                                } elseif ($mn -eq 'ExportParameters') {
                                    $a = $ins.Previous; while ($a -and $a.OpCode.Name -eq 'nop') { $a = $a.Previous }
                                    if ((Get-TcpkIlI4Value $a) -eq 1) { $isExp = $true }
                                } elseif ($mn -eq 'Export' -and $dt -match '(?i)X509Certificate') {
                                    $a = $ins.Previous; while ($a -and $a.OpCode.Name -eq 'nop') { $a = $a.Previous }
                                    if ((Get-TcpkIlI4Value $a) -eq 3) { $isExp = $true }   # X509ContentType.Pfx / Pkcs12 = 3
                                }
                                if ($isExp) {
                                    $nx = $ins.Next; while ($nx -and $nx.OpCode.Name -eq 'nop') { $nx = $nx.Next }
                                    if ($nx -and ($nx.OpCode.Name -eq 'call' -or $nx.OpCode.Name -eq 'callvirt')) {
                                        $sink = $nx.Operand -as [Mono.Cecil.MethodReference]
                                        if ($sink) {
                                            $sn = "$($sink.Name)"; $sdt = "$($sink.DeclaringType.FullName)"
                                            if (($sdt -match '(?i)System\.IO\.File$' -and $sn -match '(?i)^(WriteAll|AppendAll)') -or
                                                ($sdt -match '(?i)System\.IO\.(FileStream|StreamWriter|BinaryWriter)' -and $sn -match '(?i)^Write')) {
                                                $kind = 'exported-private-key-to-disk'; $sev = 'HIGH'
                                                $reason = "Private key export ($mn) passed straight to $($sink.DeclaringType.Name).$($sn): the private key material is written to disk in the clear."
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    elseif ($opn -eq 'stfld') {
                        $fref = $ins.Operand -as [Mono.Cecil.FieldReference]
                        if ($fref -and "$($fref.Name)" -eq 'KeyContainerName' -and "$($fref.DeclaringType.FullName)" -match '(?i)CspParameters') {
                            $a = $ins.Previous; while ($a -and $a.OpCode.Name -eq 'nop') { $a = $a.Previous }
                            if ($a -and $a.OpCode.Name -eq 'ldstr') {
                                $kind = 'hardcoded-key-container'; $sev = 'HIGH'
                                $reason = "CspParameters.KeyContainerName set from the literal '$($a.Operand)': a named user key container that any local process in the same session can open."
                            }
                        }
                    }

                    if (-not $kind) { continue }
                    # IL proof snippet: up to 5 instructions ending at this construct.
                    $back = New-Object 'System.Collections.Generic.List[object]'
                    $p = $ins; $c = 0
                    while ($p -and $c -lt 5) { $back.Insert(0, $p); $p = $p.Previous; $c++ }
                    $snip = New-Object 'System.Collections.Generic.List[string]'
                    foreach ($bi in $back) { $bo = if ($null -ne $bi.Operand) { " $($bi.Operand)" } else { '' }; $snip.Add(("  {0,-12}{1}" -f $bi.OpCode.Name, $bo)) }
                    $ns  = if ($t.Namespace) { $t.Namespace } else { '(global namespace)' }
                    $tok = '0x{0:X8}' -f $m.MetadataToken.ToInt32()
                    $out.Add([pscustomobject]@{
                        File = $fileName; Assembly = $asm.MainModule.Name; Namespace = $ns; Type = $t.FullName
                        Method = $m.Name; Token = $tok; Kind = $kind; Reason = $reason; Severity = $sev; Il = ($snip -join "`n")
                    })
                }
            }
        }
        return $out.ToArray()
    } finally {
        if ($asm) { $asm.Dispose() }
    }
}

# Deterministic Json.NET TypeNameHandling detection from IL. TypeNameHandling != None
# turns JsonConvert.DeserializeObject / JsonSerializer into a polymorphic-deserialization
# RCE gadget (the JSON embeds "$type" and instantiates arbitrary types). A source-string
# match sees the enum NAME but not the value; this reads the constant fed to
# set_TypeNameHandling and reports only a proven non-None setting. Enum: None=0, Objects=1,
# Arrays=2, All=3, Auto=4. Returns one verdict per dangerous set, plain strings (survive Dispose).
function Get-TcpkTypeNameHandlingVerdicts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$DllPath)
    if (-not (Initialize-TcpkCecil)) { return @() }
    if (-not (Test-Path -LiteralPath $DllPath)) { return @() }
    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($DllPath) } catch { return @() }
    $fileName = Split-Path -Leaf $DllPath
    $names = @{ 1 = 'Objects'; 2 = 'Arrays'; 3 = 'All'; 4 = 'Auto' }
    $out = New-Object 'System.Collections.Generic.List[object]'
    try {
        foreach ($t in $asm.MainModule.GetTypes()) {
            foreach ($m in $t.Methods) {
                if (-not $m.HasBody) { continue }
                foreach ($ins in $m.Body.Instructions) {
                    $opn = $ins.OpCode.Name
                    if ($opn -ne 'call' -and $opn -ne 'callvirt') { continue }
                    $mref = $ins.Operand -as [Mono.Cecil.MethodReference]
                    if ($null -eq $mref -or "$($mref.Name)" -ne 'set_TypeNameHandling') { continue }
                    if ("$($mref.DeclaringType.FullName)" -notmatch '(?i)Newtonsoft\.Json') { continue }
                    $arg = $ins.Previous; while ($arg -and $arg.OpCode.Name -eq 'nop') { $arg = $arg.Previous }
                    $val = Get-TcpkIlI4Value $arg
                    if ($null -eq $val -or $val -le 0) { continue }   # None (0) or dynamic -> not a proven gadget
                    $nm = if ($names.ContainsKey([int]$val)) { $names[[int]$val] } else { "value $val" }
                    # All / Auto are the classic exploited settings -> CRITICAL; Objects/Arrays HIGH.
                    $sev = if ($val -eq 3 -or $val -eq 4) { 'CRITICAL' } else { 'HIGH' }
                    $back = New-Object 'System.Collections.Generic.List[object]'
                    $p = $ins; $c = 0
                    while ($p -and $c -lt 4) { $back.Insert(0, $p); $p = $p.Previous; $c++ }
                    $snip = New-Object 'System.Collections.Generic.List[string]'
                    foreach ($bi in $back) { $bo = if ($null -ne $bi.Operand) { " $($bi.Operand)" } else { '' }; $snip.Add(("  {0,-12}{1}" -f $bi.OpCode.Name, $bo)) }
                    $ns  = if ($t.Namespace) { $t.Namespace } else { '(global namespace)' }
                    $tok = '0x{0:X8}' -f $m.MetadataToken.ToInt32()
                    $out.Add([pscustomobject]@{
                        File = $fileName; Assembly = $asm.MainModule.Name; Namespace = $ns; Type = $t.FullName
                        Method = $m.Name; Token = $tok; Value = [int]$val; Name = $nm; Severity = $sev
                        Reason = "TypeNameHandling.$nm (ldc.i4.$val) set on $($mref.DeclaringType.Name): polymorphic deserialization is enabled."
                        Il = ($snip -join "`n")
                    })
                }
            }
        }
        return $out.ToArray()
    } finally {
        if ($asm) { $asm.Dispose() }
    }
}

# Client-side authorization gates, read from METADATA rather than the string table.
#
# WHY NOT A STRING SCAN. The obvious implementation looks for gate-shaped names in the
# decoded bytes of the file. That has two failure modes and the same run hits both: any
# assembly that merely CONTAINS the text matches, so a bundled third-party library reports
# a gate it does not have, while a genuine gate goes unreported because nothing checks
# whether the name is ever actually used in a decision. Reading FieldDefinition and
# PropertyDefinition names off the metadata tables removes the first, and requiring the
# member to reach a conditional branch removes the second.
#
# WHAT THIS CANNOT SEE, stated because the gap is real. Local variable names do not survive
# a release build without a PDB, so a gate held in a local is invisible here no matter what
# it is called. Only fields and properties are detectable. A value read from a database,
# a response or a file and branched on immediately is a client-side gate too, and finding
# that shape needs taint analysis rather than a name.
#
# The branch window is deliberately short. A load and the test that consumes it are adjacent
# in practice, and widening it starts pairing a load with an unrelated branch further down.
$script:TcpkIlBranchOps = @('brtrue', 'brtrue.s', 'brfalse', 'brfalse.s', 'beq', 'beq.s',
                            'bne.un', 'bne.un.s', 'ceq', 'cgt', 'cgt.un', 'clt', 'clt.un')

function Get-TcpkClientGateVerdicts {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$DllPath,
        [Parameter(Mandatory)][string]$NameRegex
    )
    if (-not (Initialize-TcpkCecil)) { return @() }
    if (-not (Test-Path -LiteralPath $DllPath)) { return @() }
    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($DllPath) } catch { return @() }
    $fileName = Split-Path -Leaf $DllPath
    $out = New-Object 'System.Collections.Generic.List[object]'
    try {
        foreach ($t in $asm.MainModule.GetTypes()) {
            foreach ($m in $t.Methods) {
                if (-not $m.HasBody) { continue }
                foreach ($ins in $m.Body.Instructions) {
                    $opn = "$($ins.OpCode.Name)"
                    $member = ''
                    if ($opn -eq 'ldfld' -or $opn -eq 'ldsfld') {
                        $fref = $ins.Operand -as [Mono.Cecil.FieldReference]
                        if ($null -ne $fref) { $member = "$($fref.Name)" }
                    } elseif ($opn -eq 'call' -or $opn -eq 'callvirt') {
                        $mref = $ins.Operand -as [Mono.Cecil.MethodReference]
                        # A property read compiles to a get_ accessor call. Strip the prefix so
                        # the caller's pattern matches the property name people actually write.
                        if ($null -ne $mref -and "$($mref.Name)".StartsWith('get_')) { $member = "$($mref.Name)".Substring(4) }
                    }
                    if (-not $member) { continue }
                    if ($member -notmatch $NameRegex) { continue }

                    # Is the loaded value actually used to decide something? Walk forward a
                    # few instructions for a branch or comparison that consumes it.
                    $branch = ''
                    $nx = $ins.Next; $steps = 0
                    while ($nx -and $steps -lt 4) {
                        $nop = "$($nx.OpCode.Name)"
                        if ($nop -eq 'nop') { $nx = $nx.Next; continue }
                        if ($script:TcpkIlBranchOps -contains $nop) { $branch = $nop; break }
                        $nx = $nx.Next; $steps++
                    }
                    if (-not $branch) { continue }

                    $back = New-Object 'System.Collections.Generic.List[object]'
                    $pi = $ins; $c = 0
                    while ($pi -and $c -lt 3) { $back.Insert(0, $pi); $pi = $pi.Previous; $c++ }
                    if ($nx) { $back.Add($nx) }
                    $snip = New-Object 'System.Collections.Generic.List[string]'
                    foreach ($bi in $back) {
                        $bo = ''
                        if ($null -ne $bi.Operand) { $bo = " $($bi.Operand)" }
                        $snip.Add(("  {0,-12}{1}" -f $bi.OpCode.Name, $bo))
                    }
                    $ns = if ($t.Namespace) { $t.Namespace } else { '(global namespace)' }
                    $out.Add([pscustomobject]@{
                        File = $fileName; Assembly = $asm.MainModule.Name; Namespace = $ns
                        Type = $t.FullName; Method = $m.Name
                        Token = ('0x{0:X8}' -f $m.MetadataToken.ToInt32())
                        Member = $member; Branch = $branch
                        Reason = "'$member' is loaded and consumed by '$branch', so the decision is made in this process."
                        Il = ($snip -join "`n")
                    })
                }
            }
        }
        return $out.ToArray()
    } finally {
        if ($asm) { $asm.Dispose() }
    }
}

# Credential literals reaching a credential-consuming API.
#
# WHY NAME-BASED SECRET SCANNING MISSES THIS. The usual detectors key on a name next to a
# value: a config key called Password, a JSON field called apiKey, an assignment to a
# variable called token. That finds secrets in configuration and misses them in code,
# because a credential passed POSITIONALLY has no name anywhere near it. Entropy scoring
# does not rescue it either: a short human-chosen password is low entropy by construction,
# which is exactly what makes it a bad password and what makes it invisible to an entropy
# threshold.
#
# The name that is missing from the argument is present on the PARAMETER, in metadata. So
# the signal is not the literal, it is the literal arriving at an API whose signature says
# the value is a credential. That is checkable and it does not depend on what the secret
# looks like.
#
# Deliberately narrow: only APIs whose whole purpose is to take a credential. A generic
# ldstr into any method would report every string in the assembly.
#
# Three shapes reach the argument: inline (ldstr in a short window before the call), a
# local (ldloc of a slot only ever stored from one ldstr) and a static readonly field
# (ldsfld of an initonly field whose only store is an ldstr in its type's .cctor). The last
# two are straight-line def-use, not dataflow: no flow across methods, no field set
# elsewhere, no string built at run time.
$script:TcpkIlCredentialApiRx = '(?i)(System\.Net\.NetworkCredential::\.ctor|::set_Credentials|::set_Password|::set_UserName|::set_UserId|SmtpClient::set_Credentials|FtpWebRequest::set_Credentials|SqlConnection::\.ctor|::set_ConnectionString|SqlCredential::\.ctor|::set_ClientSecret|::set_ApiKey|::set_AccessKey|::set_SecretKey|X509Certificate2::\.ctor)'

# The ldstr indexes behind local $Local, or $null. Every store to it in the method must be
# fed, in straight-line code, by an ldstr of one value longer than one character, and its
# address is never taken. A store after the call counts too, since branches are not followed.
function Get-TcpkIlLocalLiteral {
    param($Info, [int]$Local)
    if ($Info.Addr.Contains($Local)) { return $null }
    $st = $Info.Stores[$Local]
    if (-not $st -or $st.Count -lt 1) { return $null }
    $defs = New-Object 'System.Collections.Generic.List[int]'
    $value = $null
    foreach ($si in $st) {
        $p = Get-TcpkIlProducer -Info $Info -Index $si -Depth 0
        if ($p -lt 0) { return $null }
        $src = $Info.Instrs[$p]
        if ("$($src.OpCode.Name)" -ne 'ldstr') { return $null }
        $s = "$($src.Operand)"
        if ($s.Length -le 1) { return $null }
        if ($null -ne $value -and $s -cne $value) { return $null }
        $value = $s
        $defs.Add($p)
    }
    return ,$defs
}

# The field name, its .cctor and the ldstr when $FieldRef is a static readonly field of this
# module whose one store in the module is an ldstr in its own type's .cctor, or $null.
# Get-TcpkIlFieldStores counts a taken address as a second store.
function Get-TcpkIlStaticReadonlyLiteral {
    param($Ctx, $FieldRef)
    $fd = $FieldRef -as [Mono.Cecil.FieldDefinition]
    if ($null -eq $fd -or -not $fd.IsStatic -or -not $fd.IsInitOnly) { return $null }
    $st = (Get-TcpkIlFieldStores -Ctx $Ctx)["$($fd.FullName)"]
    if (-not $st -or $st.Count -ne 1 -or $st[0].I -lt 0) { return $null }
    $cm = $st[0].M
    if ("$($cm.Name)" -ne '.cctor' -or -not [object]::ReferenceEquals($cm.DeclaringType, $fd.DeclaringType)) { return $null }
    $ci = Get-TcpkIlMethodInfo -Ctx $Ctx -Method $cm
    # The store map keys ignore case, so the store must be to this very field.
    $sti = $ci.Instrs[$st[0].I]
    if ("$($sti.OpCode.Name)" -ne 'stsfld' -or -not [object]::ReferenceEquals($sti.Operand, $fd)) { return $null }
    $p = Get-TcpkIlProducer -Info $ci -Index $st[0].I -Depth 0
    if ($p -lt 0) { return $null }
    $src = $ci.Instrs[$p]
    if ("$($src.OpCode.Name)" -ne 'ldstr' -or "$($src.Operand)".Length -le 1) { return $null }
    return [pscustomobject]@{ Name = "$($fd.DeclaringType.FullName)::$($fd.Name)"; Method = $cm; Ldstr = $src }
}

function Get-TcpkCredentialLiteralVerdicts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$DllPath)
    if (-not (Initialize-TcpkCecil)) { return @() }
    if (-not (Test-Path -LiteralPath $DllPath)) { return @() }
    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($DllPath) } catch { return @() }
    $fileName = Split-Path -Leaf $DllPath
    $out = New-Object 'System.Collections.Generic.List[object]'
    try {
        $types = @($asm.MainModule.GetTypes())
        # Shared with the load-site walk: per-method stores and join points, module field stores.
        $ctx = @{ Types = $types; Methods = @{}; Fields = $null; Budget = 0; Seen = (New-Object 'System.Collections.Generic.HashSet[string]') }
        foreach ($t in $types) {
            foreach ($m in $t.Methods) {
                if (-not $m.HasBody) { continue }
                $info = $null
                # Local index -> Get-TcpkIlLocalLiteral result and its offsets, once per method.
                $llc = @{}
                $ix = -1
                foreach ($ins in $m.Body.Instructions) {
                    $ix++
                    $opn = "$($ins.OpCode.Name)"
                    if ($opn -ne 'call' -and $opn -ne 'callvirt' -and $opn -ne 'newobj') { continue }
                    $mref = $ins.Operand -as [Mono.Cecil.MethodReference]
                    if ($null -eq $mref) { continue }
                    $sig = "$($mref.DeclaringType.FullName)::$($mref.Name)"
                    if ($sig -notmatch $script:TcpkIlCredentialApiRx) { continue }

                    # Walk back over the argument loads for this call. The window is the
                    # parameter count plus a little slack, so a literal further up the method
                    # belonging to an unrelated call is not attributed here.
                    $argc = 0
                    try { $argc = [int]$mref.Parameters.Count } catch { $argc = 0 }
                    $window = $argc + 3
                    $lits = New-Object 'System.Collections.Generic.List[string]'
                    # ldstr offsets already counted, so a local stored inside the window is
                    # not counted twice below.
                    $counted = New-Object 'System.Collections.Generic.HashSet[int]'
                    $pi = $ins.Previous; $c = 0
                    while ($pi -and $c -lt $window) {
                        if ("$($pi.OpCode.Name)" -eq 'ldstr') {
                            $v = "$($pi.Operand)"
                            # An empty literal is the documented way to say "no credential",
                            # and a single character cannot be one.
                            if ($v.Length -gt 1) { $lits.Insert(0, $v); [void]$counted.Add($pi.Offset) }
                        }
                        $pi = $pi.Previous; $c++
                    }

                    # Backward def-use for each argument slot: the instruction that pushed it,
                    # found in straight-line code, and a local or a static readonly field that
                    # only ever holds one literal. Never prints the value.
                    $shapes = New-Object 'System.Collections.Generic.List[string]'
                    $defNotes = New-Object 'System.Collections.Generic.List[string]'
                    if ($lits.Count -gt 0) { $shapes.Add('inline') }
                    $viaDefs = 0
                    if ($argc -gt 0) {
                        if ($null -eq $info) { $info = Get-TcpkIlMethodInfo -Ctx $ctx -Method $m }
                        for ($ap = 0; $ap -lt $argc; $ap++) {
                            $pix = Get-TcpkIlProducer -Info $info -Index $ix -Depth ($argc - 1 - $ap)
                            if ($pix -lt 0) { continue }
                            $al = $info.Instrs[$pix]
                            $aln = "$($al.OpCode.Name)"
                            if ($aln -match '^ldloc(\.[0-3]|\.s)?$') {
                                $lx = Get-TcpkIlLocalIndex -Ins $al
                                if ($lx -lt 0) { continue }
                                # Once per local per method, so many calls on one local stay linear.
                                if (-not $llc.ContainsKey($lx)) {
                                    $llc[$lx] = $null
                                    $st = Get-TcpkIlLocalLiteral -Info $info -Local $lx
                                    if ($null -ne $st) {
                                        $off = New-Object 'System.Collections.Generic.HashSet[int]'
                                        $at = New-Object 'System.Collections.Generic.List[string]'
                                        foreach ($sd in $st) {
                                            [void]$off.Add($info.Instrs[$sd].Offset)
                                            if ($at.Count -lt 4) { $at.Add(('IL_{0:x4}' -f $info.Instrs[$sd].Offset)) }
                                        }
                                        $more = ''
                                        if ($st.Count -gt 4) { $more = " and $($st.Count - 4) more" }
                                        $llc[$lx] = [pscustomobject]@{ Off = $off; At = (($at -join ', ') + $more) }
                                    }
                                }
                                $ll = $llc[$lx]
                                if ($null -eq $ll) { continue }
                                if ($ll.Off.Overlaps($counted)) { continue }
                                $counted.UnionWith($ll.Off)
                                $viaDefs++
                                $tag = "local $lx"
                                if (-not $shapes.Contains($tag)) { $shapes.Add($tag) }
                                $defNotes.Add("  -- $tag ($aln at IL_$('{0:x4}' -f $al.Offset)): every store is an ldstr of one value, at $($ll.At); value withheld")
                            } elseif ($aln -eq 'ldsfld') {
                                $sf = Get-TcpkIlStaticReadonlyLiteral -Ctx $ctx -FieldRef $al.Operand
                                if ($null -eq $sf) { continue }
                                $tag = "static readonly field $($sf.Name)"
                                if ($shapes.Contains($tag)) { continue }
                                # A .cctor that stores the field and then makes the call: its ldstr
                                # may already be counted inline or through a local.
                                if ([object]::ReferenceEquals($sf.Method, $m)) {
                                    if ($counted.Contains($sf.Ldstr.Offset)) { continue }
                                    [void]$counted.Add($sf.Ldstr.Offset)
                                }
                                $shapes.Add($tag)
                                $viaDefs++
                                $defNotes.Add("  -- $tag (ldsfld at IL_$('{0:x4}' -f $al.Offset)): only store is an ldstr in $($sf.Method.DeclaringType.FullName)::.cctor at IL_$('{0:x4}' -f $sf.Ldstr.Offset); value withheld")
                            }
                        }
                    }
                    $total = $lits.Count + $viaDefs
                    if ($total -eq 0) { continue }

                    $ns = if ($t.Namespace) { $t.Namespace } else { '(global namespace)' }
                    $snip = New-Object 'System.Collections.Generic.List[string]'
                    $back = New-Object 'System.Collections.Generic.List[object]'
                    $bp = $ins; $bc = 0
                    while ($bp -and $bc -lt ($window + 1)) { $back.Insert(0, $bp); $bp = $bp.Previous; $bc++ }
                    foreach ($bi in $back) {
                        $bo = ''
                        # An ldstr operand is the literal itself: the snippet goes into the finding's
                        # Description, so only its length is shown.
                        if ("$($bi.OpCode.Code)" -eq 'Ldstr') { $bo = " <value withheld, $("$($bi.Operand)".Length) chars>" }
                        elseif ($null -ne $bi.Operand) { $bo = " $($bi.Operand)" }
                        $snip.Add(("  {0,-12}{1}" -f $bi.OpCode.Name, $bo))
                    }
                    foreach ($dn in $defNotes) { $snip.Add($dn) }
                    $out.Add([pscustomobject]@{
                        File = $fileName; Assembly = $asm.MainModule.Name; Namespace = $ns
                        Type = $t.FullName; Method = $m.Name
                        Token = ('0x{0:X8}' -f $m.MetadataToken.ToInt32())
                        Api = $sig; LiteralCount = $total
                        Shapes = $shapes.ToArray()
                        Reason = "$total string literal(s) reach arguments of $sig, which takes a credential (shape: $($shapes -join '; '))."
                        Il = ($snip -join "`n")
                    })
                }
            }
        }
        return $out.ToArray()
    } finally {
        if ($asm) { $asm.Dispose() }
    }
}

# Constant vs dynamic IL load opcodes (for the argument-source heuristic below).
$script:TcpkIlConstLoads = @(
    'ldstr','ldnull','ldc.i4','ldc.i4.s','ldc.i4.m1',
    'ldc.i4.0','ldc.i4.1','ldc.i4.2','ldc.i4.3','ldc.i4.4','ldc.i4.5','ldc.i4.6','ldc.i4.7','ldc.i4.8',
    'ldc.i8','ldc.r4','ldc.r8'
)
$script:TcpkIlDynLoads = @(
    'ldarg.0','ldarg.1','ldarg.2','ldarg.3','ldarg','ldarg.s','ldarga','ldarga.s',
    'ldloc.0','ldloc.1','ldloc.2','ldloc.3','ldloc','ldloc.s','ldloca','ldloca.s',
    'ldfld','ldflda','ldsfld','ldsflda','ldelem','ldelem.ref','ldelema','ldobj','call','callvirt'
)

# External-INPUT source APIs (matched against a call target's "DeclaringType::Method").
# A bounded taint signal: if the method that feeds a dangerous sink also pulls data
# from one of these (file/console/env/registry/network/IPC/HTTP-request), the dynamic
# argument is treated as potentially attacker-influenced ('tainted'), not just internal.
$script:TcpkIlSourceApiRx = '(?i)(System\.IO\.File::(Read|Open)|StreamReader::(ReadToEnd|ReadLine|Read)|ReadAllText|ReadAllBytes|ReadAllLines|Console::(ReadLine|Read|get_In)|Environment::(GetEnvironmentVariable|ExpandEnvironmentStrings|GetCommandLineArgs)|Microsoft\.Win32\.Registry|RegistryKey::(GetValue|OpenSubKey)|WebClient::(DownloadString|DownloadData|OpenRead)|HttpClient::(GetString|GetByteArray|GetStream|Get|Send|PostAsync)|ReadAsStringAsync|ReadAsByteArrayAsync|ReadAsStream|NamedPipe|PipeStream::Read|Socket::(Receive|Read)|SqlDataReader|HttpRequest(Base)?::(get_Form|get_QueryString|get_Params|get_Item|get_InputStream)|::get_QueryString|HttpListenerRequest|FileDialog::get_FileName|Clipboard::(GetText|GetData|GetImage|GetFileDropList|GetContent)|DataObject::GetData|DragEventArgs::get_Data|::(Deserialize|DeserializeObject|ReadObject))'

# --- interprocedural taint helpers -------------------------------------------
# Resolve the local-variable slot index an ldloc/stloc opcode refers to (-1 if the
# instruction is not a local load/store). Handles both the packed forms (ldloc.0..3)
# and the operand forms (ldloc / ldloc.s -> VariableDefinition.Index).
function Get-TcpkIlLocalIndex {
    param($Ins)
    switch ($Ins.OpCode.Name) {
        'ldloc.0' { return 0 } 'ldloc.1' { return 1 } 'ldloc.2' { return 2 } 'ldloc.3' { return 3 }
        'stloc.0' { return 0 } 'stloc.1' { return 1 } 'stloc.2' { return 2 } 'stloc.3' { return 3 }
    }
    if ($Ins.OpCode.Name -in 'ldloc','ldloc.s','stloc','stloc.s') {
        $v = $Ins.Operand -as [Mono.Cecil.Cil.VariableDefinition]
        if ($v) { return $v.Index }
    }
    return -1
}

# Build (cached per assembly) the set of "tainted-returning" methods: value-returning
# methods whose body transitively reaches an external-input source API. This is the
# interprocedural backbone -- it lets a sink fed by the RESULT of another method
# (var x = ReadConfig(); Process.Start(x)) be recognised as tainted even though the
# source read lives in a different method. Bounded to a 3-pass fixpoint over the call
# graph so it always terminates quickly even on pathological recursion.
function Get-TcpkTaintedReturningMethods {
    [CmdletBinding()] param([Parameter(Mandatory)]$Asm, [Parameter(Mandatory)][string]$Key)
    # ,return the set (comma-wrap) so PowerShell does NOT unroll the HashSet to its elements
    if ($script:TcpkTaintedReturningCache.ContainsKey($Key)) { return ,$script:TcpkTaintedReturningCache[$Key] }
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    $callOps = @('call','callvirt','newobj')
    $valueMethods = New-Object 'System.Collections.Generic.List[object]'
    try {
        foreach ($t in $Asm.MainModule.GetTypes()) {
            foreach ($m in $t.Methods) {
                if (-not $m.HasBody) { continue }
                $rt = ''; try { $rt = "$($m.ReturnType.FullName)" } catch { }
                if ($rt -eq 'System.Void' -or $rt -eq '') { continue }  # only value-returning methods carry taint OUT
                $direct = $false
                $calls = New-Object 'System.Collections.Generic.List[string]'
                foreach ($ins in $m.Body.Instructions) {
                    if ($callOps -notcontains $ins.OpCode.Name) { continue }
                    $r = $ins.Operand -as [Mono.Cecil.MethodReference]
                    if (-not $r) { continue }
                    if ("$($r.DeclaringType.FullName)::$($r.Name)" -match $script:TcpkIlSourceApiRx) { $direct = $true }
                    $calls.Add("$($r.FullName)")
                }
                if ($direct) { [void]$set.Add("$($m.FullName)") }
                $valueMethods.Add([pscustomobject]@{ Full = "$($m.FullName)"; Calls = $calls })
            }
        }
        # Transitive closure: a value-returning method that calls a tainted-returning
        # method is itself tainted-returning. Fixpoint capped at 3 passes.
        for ($pass = 0; $pass -lt 3; $pass++) {
            $changed = $false
            foreach ($vm in $valueMethods) {
                if ($set.Contains($vm.Full)) { continue }
                foreach ($c in $vm.Calls) { if ($set.Contains($c)) { [void]$set.Add($vm.Full); $changed = $true; break } }
            }
            if (-not $changed) { break }
        }
    } catch { }
    $script:TcpkTaintedReturningCache[$Key] = $set
    return ,$set
}

# Cross-assembly taint backbone: a helper DLL beside the target may read external input
# and RETURN it (Config.Read(), Util.GetArg()), then the main DLL feeds that result into a
# sink -- a source->sink path that spans the assembly boundary. Union the tainted-returning
# method sets of every first-party DLL/EXE in the directory (each cached per assembly), so a
# call in DLL B to a tainted-returning method defined in DLL A is recognised. Cached per
# directory. PURELY ADDITIVE: it only adds real tainted-returning FullNames, so it can find
# MORE genuine cross-assembly bugs but never removes an existing verdict.
function Get-TcpkCrossAsmTaintedReturning {
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Dir, [int]$MaxDlls = 40)
    if ($script:TcpkCrossAsmCache.ContainsKey($Dir)) { return , $script:TcpkCrossAsmCache[$Dir] }
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    try {
        $dlls = @(Get-ChildItem -LiteralPath $Dir -File -ErrorAction SilentlyContinue |
                  Where-Object { ($_.Extension -ieq '.dll' -or $_.Extension -ieq '.exe') -and -not (Test-TcpkIsFrameworkFile $_.Name) } |
                  Select-Object -First $MaxDlls)
        foreach ($d in $dlls) {
            $asm = $null; try { $asm = Get-TcpkCecilAssembly $d.FullName } catch { }
            if (-not $asm) { continue }
            $tr = $null; try { $tr = Get-TcpkTaintedReturningMethods -Asm $asm -Key $d.FullName } catch { }
            if ($tr) { foreach ($mm in $tr) { [void]$set.Add($mm) } }
        }
    } catch { }
    $script:TcpkCrossAsmCache[$Dir] = $set
    return , $set
}

# Forward intra-method dataflow: which local slots end up holding external-input-
# derived ("tainted") values. A local is tainted when assigned directly from (a) a
# source-API or tainted-returning call, (b) a caller parameter in a reachable method,
# or (c) another already-tainted local. Iterated to a 3-pass fixpoint so assignment
# order does not matter. Deliberately PRECISE (direct assignment only) to avoid
# re-introducing false positives -- it completes the interprocedural signal so a
# cross-method source can reach a sink through an intermediate local.
function Get-TcpkMethodTaintedLocals {
    [CmdletBinding()] param([Parameter(Mandatory)]$Instrs, [bool]$Reachable, $TaintedReturning, $TaintedFields, $Variables)
    $tl = New-Object 'System.Collections.Generic.HashSet[int]'
    if ($null -eq $TaintedReturning) { $TaintedReturning = New-Object 'System.Collections.Generic.HashSet[string]' }
    if ($null -eq $TaintedFields)    { $TaintedFields    = New-Object 'System.Collections.Generic.HashSet[string]' }

    # StringBuilder-carried taint: sb.Append(input); ...; sql = sb.ToString() is THE
    # dominant SQL / command concatenation idiom, and without this the trail dies at
    # ToString (not a source). $sbSlots = locals declared StringBuilder; $sbTainted =
    # those that have received an external-input-derived value. Needs $Variables (the
    # method's local list); absent it, this degrades to the prior behaviour exactly.
    $sbSlots   = New-Object 'System.Collections.Generic.HashSet[int]'
    $sbTainted = New-Object 'System.Collections.Generic.HashSet[int]'
    if ($Variables) {
        for ($vi = 0; $vi -lt $Variables.Count; $vi++) {
            $vt = ''; try { $vt = "$($Variables[$vi].VariableType.FullName)" } catch { }
            if ($vt -eq 'System.Text.StringBuilder') { [void]$sbSlots.Add($vi) }
        }
    }

    for ($pass = 0; $pass -lt 3; $pass++) {
        $changed = $false

        # (a) A tainted Append / AppendLine / AppendFormat / Insert / Replace argument
        # marks the receiver StringBuilder slot as a tainted carrier.
        if ($sbSlots.Count) {
            for ($k = 0; $k -lt $Instrs.Count; $k++) {
                $ci = $Instrs[$k]; $cin = $ci.OpCode.Name
                if ($cin -ne 'call' -and $cin -ne 'callvirt') { continue }
                $cr = $ci.Operand -as [Mono.Cecil.MethodReference]
                if (-not $cr -or "$($cr.DeclaringType.FullName)" -ne 'System.Text.StringBuilder') { continue }
                if ("$($cr.Name)" -notmatch '^(Append|AppendLine|AppendFormat|Insert|Replace)$') { continue }
                # receiver = nearest preceding ldloc of a StringBuilder slot
                $recIdx = -1; $recSlot = -1
                for ($q = $k - 1; $q -ge 0; $q--) {
                    if ($Instrs[$q].OpCode.Name -like 'ldloc*') {
                        $qs = Get-TcpkIlLocalIndex $Instrs[$q]
                        if ($qs -ge 0 -and $sbSlots.Contains($qs)) { $recIdx = $q; $recSlot = $qs; break }
                    }
                }
                if ($recSlot -lt 0 -or $sbTainted.Contains($recSlot)) { continue }
                # any value pushed between the receiver load and the call that is tainted
                $argTainted = $false
                for ($j = $k - 1; $j -gt $recIdx; $j--) {
                    $jin = $Instrs[$j]; $jn = $jin.OpCode.Name
                    if ($jn -eq 'nop' -or $jn -eq 'dup' -or $jn -eq 'box' -or $jn -like 'conv.*') { continue }
                    if ($jn -eq 'call' -or $jn -eq 'callvirt' -or $jn -eq 'newobj') {
                        $jr = $jin.Operand -as [Mono.Cecil.MethodReference]
                        if ($jr -and ("$($jr.DeclaringType.FullName)::$($jr.Name)" -match $script:TcpkIlSourceApiRx -or $TaintedReturning.Contains("$($jr.FullName)"))) { $argTainted = $true; break }
                    }
                    elseif ($jn -in 'ldarg.1','ldarg.2','ldarg.3','ldarg.s','ldarg') { if ($Reachable) { $argTainted = $true; break } }
                    elseif ($jn -like 'ldloc*') { $js = Get-TcpkIlLocalIndex $jin; if ($js -ge 0 -and ($tl.Contains($js) -or $sbTainted.Contains($js))) { $argTainted = $true; break } }
                    elseif ($jn -eq 'ldfld' -or $jn -eq 'ldsfld') { $jf = $jin.Operand -as [Mono.Cecil.FieldReference]; if ($jf -and $TaintedFields.Contains("$($jf.FullName)")) { $argTainted = $true; break } }
                }
                if ($argTainted) { [void]$sbTainted.Add($recSlot); $changed = $true }
            }
        }

        # (b) forward local dataflow: a local is tainted when assigned from a source /
        # tainted-returning call, a caller parameter, another tainted local, a tainted
        # field, or sb.ToString() on a tainted StringBuilder.
        for ($k = 1; $k -lt $Instrs.Count; $k++) {
            $st = $Instrs[$k]
            if ($st.OpCode.Name -notlike 'stloc*') { continue }
            $li = Get-TcpkIlLocalIndex $st
            if ($li -lt 0 -or $tl.Contains($li)) { continue }
            # nearest preceding value-producing instruction (skip nop/dup/conv/box)
            $p = $k - 1
            while ($p -ge 0) {
                $pnm = $Instrs[$p].OpCode.Name
                if ($pnm -eq 'nop' -or $pnm -eq 'dup' -or $pnm -eq 'box' -or $pnm -like 'conv.*') { $p--; continue }
                break
            }
            if ($p -lt 0) { continue }
            $pin = $Instrs[$p]; $pn = $pin.OpCode.Name; $isT = $false
            if ($pn -eq 'call' -or $pn -eq 'callvirt' -or $pn -eq 'newobj') {
                $pr = $pin.Operand -as [Mono.Cecil.MethodReference]
                if ($pr) {
                    if ("$($pr.DeclaringType.FullName)::$($pr.Name)" -match $script:TcpkIlSourceApiRx -or $TaintedReturning.Contains("$($pr.FullName)")) { $isT = $true }
                    elseif ("$($pr.DeclaringType.FullName)" -eq 'System.Text.StringBuilder' -and "$($pr.Name)" -eq 'ToString') {
                        for ($q = $p - 1; $q -ge 0; $q--) {
                            if ($Instrs[$q].OpCode.Name -like 'ldloc*') {
                                $qs = Get-TcpkIlLocalIndex $Instrs[$q]
                                if ($qs -ge 0 -and $sbSlots.Contains($qs)) { if ($sbTainted.Contains($qs)) { $isT = $true }; break }
                            }
                        }
                    }
                }
            }
            elseif ($pn -in 'ldarg.1','ldarg.2','ldarg.3','ldarg.s','ldarg') { if ($Reachable) { $isT = $true } }
            elseif ($pn -like 'ldloc*') {
                $pli = Get-TcpkIlLocalIndex $pin
                if ($pli -ge 0 -and $tl.Contains($pli)) { $isT = $true }
            }
            elseif ($pn -eq 'ldfld' -or $pn -eq 'ldsfld') {
                $fr = $pin.Operand -as [Mono.Cecil.FieldReference]
                if ($fr -and $TaintedFields.Contains("$($fr.FullName)")) { $isT = $true }
            }
            if ($isT) { [void]$tl.Add($li); $changed = $true }
        }

        if (-not $changed) { break }
    }
    return ,$tl
}

# Build (cached per assembly) the set of "tainted FIELDS": instance/static fields that
# get ASSIGNED an external-input-derived value anywhere in the assembly (stfld/stsfld
# whose stored value is a source / tainted-returning call, a caller parameter, or a
# tainted local). A field is the classic cross-method carrier -- input is stashed in a
# field in one method (Configure) and read into a sink in another (Run) -- so tracking
# it lets the taint follow. Bounded 2-pass fixpoint (field <- field). PRECISE: direct
# assignment only, to avoid re-introducing false positives.
function Get-TcpkTaintedFields {
    [CmdletBinding()] param([Parameter(Mandatory)]$Asm, [Parameter(Mandatory)][string]$Key)
    if ($script:TcpkTaintedFieldCache.ContainsKey($Key)) { return ,$script:TcpkTaintedFieldCache[$Key] }
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    $tr  = $null
    try { $tr = Get-TcpkTaintedReturningMethods -Asm $Asm -Key $Key } catch { }
    if ($null -eq $tr) { $tr = New-Object 'System.Collections.Generic.HashSet[string]' }
    try {
        $methods = New-Object 'System.Collections.Generic.List[object]'
        foreach ($t in $Asm.MainModule.GetTypes()) {
            foreach ($m in $t.Methods) { if ($m.HasBody) { $methods.Add($m) } }
        }
        for ($pass = 0; $pass -lt 2; $pass++) {
            $changed = $false
            foreach ($m in $methods) {
                $instrs = @($m.Body.Instructions)
                # field-aware tainted locals for this method (uses the set built so far).
                # Reachable=$true is a deliberate, slightly-permissive proxy: we lack the
                # call graph in this pass, and the field indirection is itself the strong
                # signal, so treat a param-fed store as a possible taint carrier.
                $tl = Get-TcpkMethodTaintedLocals -Instrs $instrs -Reachable $true -TaintedReturning $tr -TaintedFields $set -Variables $m.Body.Variables
                for ($k = 1; $k -lt $instrs.Count; $k++) {
                    $st = $instrs[$k]
                    if ($st.OpCode.Name -ne 'stfld' -and $st.OpCode.Name -ne 'stsfld') { continue }
                    $fr = $st.Operand -as [Mono.Cecil.FieldReference]
                    if (-not $fr) { continue }
                    $fk = "$($fr.FullName)"
                    if ($set.Contains($fk)) { continue }
                    $p = $k - 1
                    while ($p -ge 0) {
                        $pnm = $instrs[$p].OpCode.Name
                        if ($pnm -eq 'nop' -or $pnm -eq 'dup' -or $pnm -eq 'box' -or $pnm -like 'conv.*') { $p--; continue }
                        break
                    }
                    if ($p -lt 0) { continue }
                    $pin = $instrs[$p]; $pn = $pin.OpCode.Name; $isT = $false
                    if ($pn -eq 'call' -or $pn -eq 'callvirt' -or $pn -eq 'newobj') {
                        $pr = $pin.Operand -as [Mono.Cecil.MethodReference]
                        if ($pr -and ("$($pr.DeclaringType.FullName)::$($pr.Name)" -match $script:TcpkIlSourceApiRx -or $tr.Contains("$($pr.FullName)"))) { $isT = $true }
                    }
                    elseif ($pn -in 'ldarg.1','ldarg.2','ldarg.3','ldarg.s','ldarg') { $isT = $true }
                    elseif ($pn -like 'ldloc*') {
                        $pli = Get-TcpkIlLocalIndex $pin
                        if ($pli -ge 0 -and $tl.Contains($pli)) { $isT = $true }
                    }
                    elseif ($pn -eq 'ldfld' -or $pn -eq 'ldsfld') {
                        $fr2 = $pin.Operand -as [Mono.Cecil.FieldReference]
                        if ($fr2 -and $set.Contains("$($fr2.FullName)")) { $isT = $true }
                    }
                    if ($isT) { [void]$set.Add($fk); $changed = $true }
                }
            }
            if (-not $changed) { break }
        }
    } catch { }
    $script:TcpkTaintedFieldCache[$Key] = $set
    return ,$set
}

# Callsite sink map: callsites.<suffix> -> the sink type(s)/method(s) to look for and
# whether the dangerous ARGUMENT carries external input (injection-class). SHARED by the
# deterministic verifier (Confirm-TcpkCallsiteUsage) and the LLM judge, so the two never
# drift on which APIs count as sinks. Each sink: T = type fragment (managed BCL) OR, with
# Mo, a method-name fragment; M = a SINGLE method-name token (it is regex-ESCAPED, so an
# alternation 'A|B' would never match -- split into two sinks); Mo = match by called
# METHOD name (any declaring type), for P/Invoke sinks.
function Get-TcpkCallsiteSinkMap {
    @{
        'command-execution'          = @{ Inj = $true;  Sinks = @(@{T='System.Diagnostics.Process'},@{T='System.Diagnostics.ProcessStartInfo'},@{T='CreateProcess';Mo=$true},@{T='WinExec';Mo=$true},@{T='ShellExecute';Mo=$true}) }
        'sql-command-construction'   = @{ Inj = $true;  Sinks = @(@{T='SqlCommand'},@{T='OleDbCommand'},@{T='OdbcCommand'},@{T='MySqlCommand'},@{T='NpgsqlCommand'},@{T='SqliteCommand'},@{T='SQLiteCommand'},@{T='System.Data.Common.DbCommand'},@{T='System.Data.IDbCommand'},@{T='System.Data.Common.DbDataAdapter'}) }
        'ssrf-request-build'         = @{ Inj = $true;  Sinks = @(@{T='System.Net.WebRequest'},@{T='System.Net.Http.HttpClient'},@{T='System.Net.Http.HttpMessageInvoker'},@{T='System.Net.WebClient'},@{T='System.Net.Http.HttpRequestMessage'},@{T='RestClient'}) }
        'nosql-command-construction' = @{ Inj = $true;  Sinks = @(@{T='MongoCollection'},@{T='IMongoCollection'},@{T='BsonJavaScript'},@{T='FilterDefinition'},@{T='LiteCollection'}) }
        'ldap-query'                 = @{ Inj = $true;  Sinks = @(@{T='System.DirectoryServices.DirectorySearcher'},@{T='System.DirectoryServices.DirectoryEntry'}) }
        'xaml-objectdataprovider-rce'= @{ Inj = $true;  Sinks = @(@{T='XamlReader'},@{T='XamlServices'},@{T='ObjectDataProvider'}) }
        # Server-side template injection: a template-engine render/compile whose template text is
        # attacker-controlled. Third-party engines, so matched by their own type names.
        'template-injection'         = @{ Inj = $true;  Sinks = @(@{T='RazorEngine'},@{T='RazorLight'},@{T='Scriban.Template'},@{T='HandlebarsDotNet'},@{T='DotLiquid.Template'},@{T='Fluid.FluidParser'},@{T='Fluid.FluidTemplate'},@{T='Nustache'},@{T='NVelocity'}) }
        # Expression / dynamic-code evaluation: an expression or script evaluator fed a
        # non-constant string. NCalc / Dynamic LINQ are expression injection; Roslyn scripting is
        # full code execution.
        'expression-injection'       = @{ Inj = $true;  Sinks = @(@{T='NCalc.Expression'},@{T='DynamicExpressionParser'},@{T='System.Linq.Dynamic'},@{T='Microsoft.CodeAnalysis.CSharp.Scripting.CSharpScript'},@{T='Microsoft.CodeAnalysis.Scripting'}) }
        'path-traversal-build'       = @{ Inj = $true;  Sinks = @(@{T='System.IO.Path';M='Combine'},@{T='System.IO.Path';M='GetFullPath'},@{T='ZipFile'}) }
        # The same load calls Get-TcpkManagedLoadSites follows to a path ($script:TcpkIlLoadSinkMap),
        # plus Assembly.Load and AppDomain.Load, which take bytes or a name and no path.
        'reflection-load'            = @{ Inj = $true;  Sinks = @(@{T='System.Reflection.Assembly';M='Load'},@{T='System.Reflection.Assembly';M='LoadFrom'},@{T='System.Reflection.Assembly';M='LoadFile'},@{T='System.Reflection.Assembly';M='UnsafeLoadFrom'},@{T='System.Activator';M='CreateInstanceFrom'},@{T='System.AppDomain';M='Load'},
                                                             @{T='System.AppDomain';M='CreateInstanceFrom'},@{T='System.AppDomain';M='CreateInstanceFromAndUnwrap'},@{T='System.AppDomain';M='ExecuteAssembly'},@{T='System.AppDomain';M='add_AssemblyResolve'},
                                                             @{T='System.Runtime.Loader.AssemblyLoadContext';M='LoadFromAssemblyPath'},@{T='System.Runtime.Loader.AssemblyLoadContext';M='LoadUnmanagedDllFromPath'},@{T='System.Runtime.Loader.AssemblyLoadContext';M='add_Resolving'},
                                                             @{T='System.Runtime.InteropServices.NativeLibrary';M='Load'},@{T='System.Runtime.InteropServices.NativeLibrary';M='TryLoad'},@{T='System.ComponentModel.Composition.Hosting.DirectoryCatalog'}) }
        'weak-symmetric-crypto'      = @{ Inj = $false; Sinks = @(@{T='DESCryptoServiceProvider'},@{T='TripleDESCryptoServiceProvider'},@{T='RC2CryptoServiceProvider'},@{T='Cryptography.DES'},@{T='Cryptography.TripleDES'},@{T='Cryptography.RC2'}) }
        'weak-hash-md5-sha1'         = @{ Inj = $false; Sinks = @(@{T='Cryptography.MD5'},@{T='MD5CryptoServiceProvider'},@{T='SHA1Managed'},@{T='SHA1CryptoServiceProvider'},@{T='Cryptography.SHA1'}) }
        'weak-rng'                   = @{ Inj = $false; Sinks = @(@{T='System.Random'}) }
        'base64-as-encryption'       = @{ Inj = $false; Sinks = @(@{T='System.Convert';M='ToBase64String'},@{T='System.Convert';M='FromBase64String'}) }
        'env-var-path-use'           = @{ Inj = $false; Sinks = @(@{T='System.Environment';M='GetEnvironmentVariable'},@{T='System.Environment';M='ExpandEnvironmentStrings'}) }
        'input-capture'              = @{ Inj = $false; Sinks = @(@{T='SetWindowsHookEx';Mo=$true},@{T='GetAsyncKeyState';Mo=$true},@{T='GetKeyboardState';Mo=$true},@{T='keybd_event';Mo=$true},@{T='RegisterRawInputDevices';Mo=$true},@{T='BitBlt';Mo=$true},@{T='PrintWindow';Mo=$true},@{T='CopyFromScreen';Mo=$true}) }
        'token-impersonation'        = @{ Inj = $false; Sinks = @(@{T='LogonUser';Mo=$true},@{T='ImpersonateLoggedOnUser';Mo=$true},@{T='ImpersonateNamedPipeClient';Mo=$true},@{T='SetThreadToken';Mo=$true},@{T='DuplicateTokenEx';Mo=$true},@{T='WindowsIdentity';M='Impersonate'}) }
        'clipboard-access'           = @{ Inj = $false; Sinks = @(@{T='System.Windows.Forms.Clipboard'},@{T='System.Windows.Clipboard'},@{T='OpenClipboard';Mo=$true},@{T='GetClipboardData';Mo=$true},@{T='SetClipboardData';Mo=$true}) }
    }
}

# Build a case-insensitive regex over a callsite suffix's sink API name fragments (the
# type leaf, e.g. Process, or the method token, e.g. Combine) for Get-TcpkMethodIl
# -CallsApi -- so the LLM judge can locate the method that INVOKES the sink. $null if
# the suffix is not a known sink family.
function Get-TcpkCallsiteSinkApiRegex {
    param([Parameter(Mandatory)][string]$Suffix)
    $spec = (Get-TcpkCallsiteSinkMap)[$Suffix]
    if (-not $spec) { return $null }
    $frags = New-Object 'System.Collections.Generic.List[string]'
    foreach ($s in $spec.Sinks) {
        if ($s.M) { [void]$frags.Add([regex]::Escape("$($s.M)")) }
        else      { [void]$frags.Add([regex]::Escape((("$($s.T)") -split '\.')[-1])) }
    }
    $uniq = @($frags | Where-Object { $_ } | Select-Object -Unique)
    if (-not $uniq.Count) { return $null }
    '(?i)(' + ($uniq -join '|') + ')'
}

# Deterministic usage analysis for a dangerous-API "sink". Loads the assembly with
# Cecil and answers three questions a substring scan cannot:
#   1) Is the API ACTUALLY invoked (call/callvirt/newobj), or did the rule match a
#      mere string/type reference?  (CallSiteCount)
#   2) Is the enclosing method REACHABLE -- public / virtual / entry point / event-
#      handler-shaped / has any in-assembly caller?  (AnyReachable)
#   3) For an injection-class sink, is the argument a hardcoded CONSTANT (ldstr/ldc:
#      not attacker-controllable), DYNAMIC (non-constant, internal), or TAINTED --
#      external input plausibly reaches it?  (AllConstant / AnyDynamic / AnyTainted)
#
# The argument check is a bounded backward scan over the IL preceding the call -- a
# heuristic, deliberately biased SAFE: any dynamic load in the window => 'dynamic'
# (we only call it 'constant' when NO dynamic source is present), so a real bug is
# never demoted on a miss. Taint is INTERPROCEDURAL: a sink is tainted not only when
# its own method reads a source (or a reachable method's parameter feeds it), but
# also when the value comes from another method that reads input and returns it --
# directly inline (Process.Start(ReadConfig())) or through a local (var x =
# ReadConfig(); Process.Start(x)). The cross-method signal is built by
# Get-TcpkTaintedReturningMethods (a cached, 3-hop fixpoint over the call graph) and
# completed per method by Get-TcpkMethodTaintedLocals (tainted-local dataflow), both
# kept PRECISE (direct assignment from a known source/tainted-returning call only) so
# the win in recall does not re-introduce false positives. $null if Cecil unavailable.
# Does a real neutralizer stand between the tainted value and this sink?
#
# WHY THE BIAS IS ONE-DIRECTIONAL. A 'neutralized' verdict maps to REFUTED in
# Get-TcpkSinkPreconditions, which caps the finding at INFO. Claiming neutralization
# wrongly therefore BURIES a real command injection, which is strictly worse than the
# current behaviour of over-claiming. Every ambiguous case here must resolve to "not
# neutralized". The taint engine above is interprocedural while this check is confined to
# one method body, so a guard living in a validation helper is MISSED: that direction
# over-reports, which is the safe direction and matches the bias this file already states.
#
# WHAT COUNTS. Only two shapes are accepted, both of which constrain the WHOLE value:
#   arglist          ProcessStartInfo.ArgumentList, where the runtime escapes each element
#                    per the CommandLineToArgvW rules, so a metacharacter inside an element
#                    cannot split it into a second argument.
#   allowlist-regex  An anchored Regex.IsMatch whose literal pattern starts '^' and ends
#                    '$', whose result feeds the next branch so that only a MATCH reaches
#                    the sink, on the same argument or local the sink then loads
#                    (Get-TcpkIlRegexGuardGap).
#
# WHAT DOES NOT COUNT, and is recorded as a weak control on a still-established path:
# quoting by concatenation (an embedded quote closes it), deny-lists (Replace/Trim/
# Substring, or return-when-IsMatch), unanchored regex ('[a-z]+' matches "a & calc.exe"),
# an anchored pattern that still admits any character ('^-.*$'), a regex whose result is
# never branched on or that tests some other value, URL encoders in front of a process
# sink, UseShellExecute=false on its own (the callee still parses its own command line),
# and ArgumentList when the tainted value is not a list element (the file name, or a
# sink that is not a process launch at all).
function Get-TcpkIlNeutralizer {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Instrs,
        [Parameter(Mandatory)][int]$SinkIndex,
        [Parameter(Mandatory)][AllowNull()][object]$SinkRef
    )

    $none = [pscustomobject]@{ Kind = 'none'; Name = ''; Detail = '' }
    if (-not $Instrs -or $SinkIndex -lt 0 -or $SinkIndex -ge $Instrs.Count) { return $none }

    $sinkIns = $Instrs[$SinkIndex]
    $sinkOffset = 0
    try { $sinkOffset = [int]$sinkIns.Offset } catch { return $none }

    # HARD DISQUALIFIER. Process.Start(String) puts the tainted value in the FILE NAME.
    # No argument escaping can help, so never claim neutralization for that overload.
    if ($SinkRef) {
        $sinkName = ''; $sinkDecl = ''; $paramCount = -1
        try { $sinkName = "$($SinkRef.Name)"; $sinkDecl = "$($SinkRef.DeclaringType.FullName)" } catch { }
        try { $paramCount = @($SinkRef.Parameters).Count } catch { $paramCount = -1 }
        if ($sinkName -eq 'Start' -and $sinkDecl -eq 'System.Diagnostics.Process' -and $paramCount -eq 1) {
            return [pscustomobject]@{ Kind = 'none'; Name = ''
                Detail = 'Process.Start(String) overload: the tainted value is the file name, which no argument escaping protects' }
        }
    }

    $weak = New-Object 'System.Collections.Generic.List[string]'
    $sawArgList = $false; $sawSetArguments = $false; $sawShellExec = $false; $sawShellTarget = $false
    $anchoredGuard = $null

    for ($k = 0; $k -lt $Instrs.Count; $k++) {
        $ins = $Instrs[$k]
        $op = ''
        try { $op = "$($ins.OpCode.Name)" } catch { continue }

        # A shell target anywhere in the method disqualifies argv separation: cmd.exe and
        # the script hosts re-parse their own command line, so argument boundaries do not
        # stop injection into what they subsequently interpret.
        if ($op -eq 'ldstr') {
            $lit = ''
            try { $lit = "$($ins.Operand)" } catch { $lit = '' }
            $litLower = $lit.ToLowerInvariant()
            foreach ($sh in @('cmd.exe', 'powershell.exe', 'pwsh.exe', 'cscript.exe', 'wscript.exe', '/c ', '-command')) {
                if ($litLower.Contains($sh)) { $sawShellTarget = $true; break }
            }
        }

        if ($op -ne 'call' -and $op -ne 'callvirt') { continue }
        $mref = $ins.Operand -as [Mono.Cecil.MethodReference]
        if ($null -eq $mref) { continue }
        $mn = ''; $dt = ''
        try { $mn = "$($mref.Name)"; $dt = "$($mref.DeclaringType.FullName)" } catch { continue }

        if ($dt -eq 'System.Diagnostics.ProcessStartInfo') {
            if ($mn -eq 'get_ArgumentList')   { $sawArgList = $true }
            if ($mn -eq 'set_Arguments')      { $sawSetArguments = $true }
            if ($mn -eq 'set_UseShellExecute') { $sawShellExec = $true }
            continue
        }

        # ---- deny-list / cosmetic sanitizers: recorded, never neutralizing -------
        if ($k -lt $SinkIndex) {
            if ($dt -eq 'System.String' -and ($mn -eq 'Replace' -or $mn -eq 'Trim' -or $mn -eq 'Substring')) {
                if ($weak.Count -lt 4) { $weak.Add("String.$mn") }
            }
            if ($dt -eq 'System.Text.RegularExpressions.Regex' -and $mn -eq 'Replace') {
                if ($weak.Count -lt 4) { $weak.Add('Regex.Replace') }
            }
            if ($dt -eq 'System.Uri' -and $mn -like 'Escape*') {
                if ($weak.Count -lt 4) { $weak.Add("Uri.$mn (URL encoder, no effect on command-line parsing)") }
            }
        }

        # ---- N2: anchored allow-list regex that dominates the sink ---------------
        if ($k -lt $SinkIndex -and $dt -eq 'System.Text.RegularExpressions.Regex' -and $mn -eq 'IsMatch') {
            # The pattern is the ldstr immediately preceding the call (skip nop), the same
            # constant-recovery technique the TypeNameHandling walker uses.
            $arg = $ins.Previous
            while ($arg -and "$($arg.OpCode.Name)" -eq 'nop') { $arg = $arg.Previous }
            $pat = ''
            if ($arg -and "$($arg.OpCode.Name)" -eq 'ldstr') {
                try { $pat = "$($arg.Operand)" } catch { $pat = '' }
            }
            if (-not $pat) {
                if ($weak.Count -lt 4) { $weak.Add('Regex.IsMatch (pattern not a literal; cannot be judged)') }
                continue
            }
            if (-not ($pat.StartsWith('^') -and $pat.EndsWith('$'))) {
                if ($weak.Count -lt 4) { $weak.Add('Regex.IsMatch (pattern not anchored ^...$, so it constrains only a substring)') }
                continue
            }
            if (Test-TcpkRegexAdmitsAnyChar $pat) {
                if ($weak.Count -lt 4) { $weak.Add('Regex.IsMatch (anchored, but the pattern admits arbitrary characters)') }
                continue
            }
            # The guard has to decide whether THIS value reaches THIS sink. Merely sitting
            # before it next to some ret/throw is not enough: return-when-matches is a
            # deny-list, and a check on another variable constrains nothing here.
            $gap = Get-TcpkIlRegexGuardGap -Instrs $Instrs -GuardIndex $k -SinkIndex $SinkIndex -SinkRef $SinkRef
            if (-not $gap) {
                $anchoredGuard = $pat
            } else {
                if ($weak.Count -lt 4) { $weak.Add("Regex.IsMatch (anchored, but $gap)") }
            }
        }
    }

    $weakDetail = ''
    if ($weak.Count) { $weakDetail = 'Weak or non-applicable controls seen: ' + ($weak -join ', ') + '.' }

    if ($anchoredGuard) {
        $shown = $anchoredGuard
        if ($shown.Length -gt 60) { $shown = $shown.Substring(0, 60) + '...' }
        return [pscustomobject]@{
            Kind   = 'allowlist-regex'
            Name   = "Regex.IsMatch(anchored) $shown"
            Detail = ('An anchored allow-list pattern constrains the whole value and its result branches ' +
                      'around the sink. ' + $weakDetail).Trim()
        }
    }

    if ($sawArgList -and -not $sawSetArguments) {
        # The flag is method-wide, but ArgumentList only escapes list elements. A tainted
        # file name (ctor or set_FileName), working directory, or a sink of another family
        # in the same method gets nothing from it, so only the list getter itself counts.
        $sinkIsArgList = $false
        try {
            $sinkIsArgList = ("$($SinkRef.DeclaringType.FullName)" -eq 'System.Diagnostics.ProcessStartInfo' -and
                              "$($SinkRef.Name)" -eq 'get_ArgumentList')
        } catch { $sinkIsArgList = $false }
        # and the getter has to feed a non-constant element into Add/Insert; otherwise the
        # taint on this site came from some other statement, not from a list element
        if ($sinkIsArgList) {
            $feeds = $false; $dynSeen = $false
            for ($f = $SinkIndex + 1; $f -lt $Instrs.Count -and $f -le $SinkIndex + 12; $f++) {
                $fop = "$($Instrs[$f].OpCode.Name)"
                if ($fop -eq 'nop') { continue }
                if ($fop -eq 'call' -or $fop -eq 'callvirt') {
                    $fr = $Instrs[$f].Operand -as [Mono.Cecil.MethodReference]
                    if ($fr -and "$($fr.DeclaringType.FullName)".StartsWith('System.Collections.ObjectModel.Collection`1') -and
                        "$($fr.Name)" -in 'Add','Insert') { $feeds = $dynSeen; break }
                    $dynSeen = $true; continue
                }
                if ($script:TcpkIlDynLoads -contains $fop) { $dynSeen = $true; continue }
                if ($script:TcpkIlConstLoads -contains $fop) { continue }
                break
            }
            if (-not $feeds) { $sinkIsArgList = $false }
        }
        if (-not $sinkIsArgList) {
            $sinkShown = ''
            try { $sinkShown = "$($SinkRef.DeclaringType.Name)::$($SinkRef.Name)" } catch { }
            return [pscustomobject]@{ Kind = 'none'; Name = ''
                Detail = ("ArgumentList is used in this method, but the tainted value reaches $sinkShown, " +
                          'which per-element argument escaping does not cover. ' + $weakDetail).Trim() }
        }
        if ($sawShellTarget) {
            return [pscustomobject]@{ Kind = 'none'; Name = ''
                Detail = ('ArgumentList is used, but a shell or script-host target appears in this method, ' +
                          'so argument separation does not prevent the callee re-parsing its own command ' +
                          'line. ' + $weakDetail).Trim() }
        }
        if ($sawShellExec) {
            return [pscustomobject]@{ Kind = 'none'; Name = ''
                Detail = ('ArgumentList is used but UseShellExecute is assigned in this method; argv ' +
                          'separation does not apply when the shell performs the launch. ' + $weakDetail).Trim() }
        }
        return [pscustomobject]@{
            Kind   = 'arglist'
            Name   = 'ProcessStartInfo.ArgumentList'
            Detail = ('Arguments are supplied as discrete list elements, which the runtime escapes ' +
                      'individually, so a metacharacter inside a value cannot split it into another ' +
                      'argument. ' + $weakDetail).Trim()
        }
    }

    if ($sawSetArguments -and $weak.Count) {
        return [pscustomobject]@{ Kind = 'none'; Name = ''
            Detail = ('Arguments assigned as a single string. ' + $weakDetail).Trim() }
    }
    return [pscustomobject]@{ Kind = 'none'; Name = ''; Detail = $weakDetail }
}

# Slot key for an instruction that loads, stores or takes the address of an argument
# or local: 'a<N>' or 'l<N>', $null for anything else. Arguments use the IL slot number
# (Sequence), so ldarg.1 and ldarg.s of the first parameter agree.
function Get-TcpkIlSlotKey {
    param($Ins)
    $op = ''
    try { $op = "$($Ins.OpCode.Name)" } catch { return $null }
    if ($op -match '^ldarg\.([0-3])$') { return "a$($matches[1])" }
    if ($op -in 'ldarg','ldarg.s','starg','starg.s','ldarga','ldarga.s') {
        $pd = $Ins.Operand -as [Mono.Cecil.ParameterDefinition]
        if ($pd) { return "a$($pd.Sequence)" }
        return $null
    }
    if ($op -in 'ldloca','ldloca.s') {
        $vd = $Ins.Operand -as [Mono.Cecil.Cil.VariableDefinition]
        if ($vd) { return "l$($vd.Index)" }
        return $null
    }
    $li = Get-TcpkIlLocalIndex $Ins
    if ($li -ge 0) { return "l$li" }
    return $null
}

# Does an anchored pattern still let any character through? A top-level '|' anchors only
# its outer branches, and '.', a negated class or \S \W \D \P admit shell and quote
# metacharacters, so such a pattern is not an allow-list.
function Test-TcpkRegexAdmitsAnyChar {
    param([string]$Pattern)
    $depth = 0; $inClass = $false
    for ($i = 0; $i -lt $Pattern.Length; $i++) {
        $c = $Pattern[$i]
        if ($c -eq '\') {
            if ($i + 1 -lt $Pattern.Length -and 'SWDP'.IndexOf($Pattern[$i + 1]) -ge 0) { return $true }
            $i++; continue
        }
        if ($inClass) { if ($c -eq ']') { $inClass = $false }; continue }
        if ($c -eq '[') {
            $inClass = $true
            if ($i + 1 -lt $Pattern.Length -and $Pattern[$i + 1] -eq '^') { return $true }
            # a ']' right after '[' is a literal, not the end of the class
            if ($i + 1 -lt $Pattern.Length -and $Pattern[$i + 1] -eq ']') { $i++ }
            continue
        }
        if ($c -eq '(') { $depth++; continue }
        if ($c -eq ')') { if ($depth -gt 0) { $depth-- }; continue }
        if ($c -eq '.') { return $true }
        if ($c -eq '|' -and $depth -eq 0) { return $true }
    }
    return $false
}

# Why the Regex.IsMatch call at $GuardIndex does NOT prove an allow-list on the value at
# the sink, or '' when it does. Proven means all of:
#   - the IsMatch result feeds the next conditional branch (through the debug-build
#     stloc/ldloc pair and any ldc.i4.0/ceq negation), so the branch tests this match;
#   - the NON-matching side of that branch runs straight to ret/throw without touching
#     the sink (return-when-matches is a deny-list and fails here);
#   - nothing else jumps or falls into the code between that branch and the sink, so the
#     check cannot be skipped;
#   - the tested value is a plain argument or local, is not reassigned before the sink,
#     reaches a text parameter of the sink, and no other non-constant value reaches a
#     text parameter (the receiver and a SqlConnection-style parameter may be dynamic).
function Get-TcpkIlRegexGuardGap {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Instrs,
        [Parameter(Mandatory)][int]$GuardIndex,
        [Parameter(Mandatory)][int]$SinkIndex,
        [AllowNull()][object]$SinkRef
    )
    $n = $Instrs.Count
    if ($GuardIndex -lt 0 -or $SinkIndex -le $GuardIndex -or $SinkIndex -ge $n) { return 'the check does not come before the sink' }
    $opAt = { param($x) "$($Instrs[$x].OpCode.Name)" }
    $at = @{}
    for ($x = 0; $x -lt $n; $x++) { $at[[int]$Instrs[$x].Offset] = $x }

    # the tested value: the load in front of the pattern ldstr
    $j = $GuardIndex - 1
    while ($j -ge 0 -and (& $opAt $j) -eq 'nop') { $j-- }
    $j--
    while ($j -ge 0 -and (& $opAt $j) -eq 'nop') { $j-- }
    if ($j -lt 0 -or (& $opAt $j) -notmatch '^(ldarg|ldloc)(\.[0-3]|\.s)?$') { return 'the tested value is not a plain argument or local' }
    $slot = Get-TcpkIlSlotKey $Instrs[$j]
    if (-not $slot) { return 'the tested value is not a plain argument or local' }

    # follow the bool to the branch that consumes it
    $neg = $false
    $b = $GuardIndex + 1
    while ($b -lt $n) {
        $op = & $opAt $b
        if ($op -eq 'nop') { $b++; continue }
        if ($op -eq 'ldc.i4.0' -and $b + 1 -lt $n -and (& $opAt ($b + 1)) -eq 'ceq') { $neg = -not $neg; $b += 2; continue }
        if ($op -match '^stloc(\.[0-3]|\.s)?$') {
            $c = $b + 1
            while ($c -lt $n -and (& $opAt $c) -eq 'nop') { $c++ }
            if ($c -lt $n -and (& $opAt $c) -match '^ldloc(\.[0-3]|\.s)?$' -and
                (Get-TcpkIlSlotKey $Instrs[$c]) -eq (Get-TcpkIlSlotKey $Instrs[$b])) { $b = $c + 1; continue }
        }
        break
    }
    if ($b -ge $SinkIndex) { return 'its result does not branch before the sink' }
    $bop = & $opAt $b
    if ($bop -notin 'brtrue','brtrue.s','brfalse','brfalse.s') { return 'its result does not feed a branch' }
    $tgt = $Instrs[$b].Operand -as [Mono.Cecil.Cil.Instruction]
    if ($null -eq $tgt -or -not $at.ContainsKey([int]$tgt.Offset)) { return 'its branch target could not be resolved' }
    # taken on a match when brtrue tests the plain result or brfalse tests its negation
    $jumpOnMatch = (($bop -like 'brtrue*') -ne $neg)
    $miss = if ($jumpOnMatch) { $b + 1 } else { $at[[int]$tgt.Offset] }

    # the non-matching path must leave without reaching the sink
    $p = $miss; $steps = 0; $left = $false
    while ($p -ge 0 -and $p -lt $n -and $steps -lt 256) {
        $steps++
        if ($p -eq $SinkIndex) { return 'a non-matching value reaches the sink (deny-list polarity)' }
        $op = & $opAt $p
        if ($op -in 'ret','throw','rethrow') { $left = $true; break }
        if ($op -in 'br','br.s','leave','leave.s') {
            $t2 = $Instrs[$p].Operand -as [Mono.Cecil.Cil.Instruction]
            if ($null -eq $t2 -or -not $at.ContainsKey([int]$t2.Offset)) { break }
            $p = $at[[int]$t2.Offset]; continue
        }
        if ($script:TcpkIlConditionalOps -contains $op -or $op -in 'endfinally','endfilter','jmp') { break }
        $p++
    }
    if (-not $left) { return 'the non-matching path cannot be shown to leave before the sink' }

    # nothing may enter (branch, sink] except from inside that stretch
    $lo = [int]$Instrs[$b].Offset; $hi = [int]$Instrs[$SinkIndex].Offset
    $inner = New-Object 'System.Collections.Generic.HashSet[int]'
    for ($x = 0; $x -lt $n; $x++) {
        $o = $Instrs[$x].Operand
        $targets = @()
        $one = $o -as [Mono.Cecil.Cil.Instruction]
        if ($one) { $targets = @([int]$one.Offset) }
        else {
            $many = $o -as [Mono.Cecil.Cil.Instruction[]]
            if ($many) { $targets = @($many | ForEach-Object { [int]$_.Offset }) }
        }
        if (-not $targets.Count) { continue }
        if ($x -ge $b -and $x -lt $SinkIndex) { foreach ($t in $targets) { [void]$inner.Add($t) }; continue }
        foreach ($t in $targets) {
            if ($t -gt $lo -and $t -le $hi) { return 'other code jumps between the check and the sink' }
        }
    }
    # a block that cannot be fallen into is reached by a jump or an exception handler
    for ($x = $b + 1; $x -le $SinkIndex; $x++) {
        if ((& $opAt ($x - 1)) -in 'br','br.s','leave','leave.s','ret','throw','rethrow','endfinally','endfilter','jmp') {
            if (-not $inner.Contains([int]$Instrs[$x].Offset)) { return 'code between the check and the sink can be entered without passing it' }
        }
    }

    # the tested value must reach the sink unchanged
    for ($x = $GuardIndex + 1; $x -lt $SinkIndex; $x++) {
        if ((& $opAt $x) -match '^(starg|stloc|ldarga|ldloca)') {
            if ((Get-TcpkIlSlotKey $Instrs[$x]) -eq $slot) { return 'the tested value is reassigned before the sink' }
        }
    }

    # and be the only non-constant text the sink gets. The taint scan cannot say which
    # load carried the taint, so a second dynamic value in a text parameter could be the
    # tainted one (Process.Start(fileField, arg), Path.Combine(_root, name)). In the
    # receiver or in a parameter that holds no text (SqlConnection, an enum) it cannot.
    $np = 0; $hasThis = $false
    try {
        $np = $SinkRef.Parameters.Count
        $hasThis = ((& $opAt $SinkIndex) -ne 'newobj' -and $SinkRef.HasThis -and -not $SinkRef.ExplicitThis)
    } catch { return 'the sink arguments could not be mapped' }
    $operands = $np + [int]$hasThis
    # walk back by stack effect until the instructions found produce exactly the
    # operands, so the window is the argument expressions and nothing else
    $ws = $SinkIndex; $need = $operands; $x = $SinkIndex - 1
    while ($need -gt 0) {
        if ($x -le $b -or ($SinkIndex - $x) -gt 64) { return 'the value passed to the sink could not be traced back to the tested value' }
        $eff = Get-TcpkIlStackEffect $Instrs[$x]
        if ($null -eq $eff) { return 'the value passed to the sink could not be traced back to the tested value' }
        $need = $need - $eff[1] + $eff[0]
        $ws = $x; $x--
    }
    # replay it. T: carries the tested value. O: carries some other non-constant value.
    # A value taken from before the window (an initializer's dup) counts as other.
    $stack = New-Object 'System.Collections.Generic.List[object]'
    # the window is straight-line code, so a slot stored in it holds that value when it is
    # loaded again (the legacy csc fills an array initializer through a temp local)
    $stored = @{}
    for ($y = $ws; $y -lt $SinkIndex; $y++) {
        $ins = $Instrs[$y]; $op = & $opAt $y
        $eff = Get-TcpkIlStackEffect $ins
        $in = New-Object 'System.Collections.Generic.List[object]'
        for ($z = 0; $z -lt $eff[0]; $z++) {
            if ($stack.Count) { $in.Add($stack[$stack.Count - 1]); $stack.RemoveAt($stack.Count - 1) }
            else { $in.Add([pscustomobject]@{ T = $false; O = $true }) }
        }
        # $in[0] is the top of the stack
        if ($op -like 'stelem*') { $in[2].T = ($in[2].T -or $in[0].T); $in[2].O = ($in[2].O -or $in[0].O); continue }
        if ($op -match '^st(loc|arg)') {
            $k = Get-TcpkIlSlotKey $ins
            if ($k) { $stored[$k] = $in[0] }
            continue
        }
        if ($eff[1] -eq 0) { continue }
        if ($op -match '^(ldarg|ldloc)(\.[0-3]|\.s)?$') {
            $k = Get-TcpkIlSlotKey $ins
            if ($k -and $stored.ContainsKey($k)) { $stack.Add($stored[$k]); continue }
        }
        # same object pushed back, so an array filled after a dup or cast is seen by
        # every copy of it
        if ($op -eq 'dup') { $stack.Add($in[0]); $stack.Add($in[0]); continue }
        if ($op -in 'box','castclass','isinst','unbox.any' -or $op -like 'conv.*') { $stack.Add($in[0]); continue }
        $anyT = $false; $anyO = $false
        foreach ($v in $in) { if ($v.T) { $anyT = $true }; if ($v.O) { $anyO = $true } }
        if ($script:TcpkIlConstLoads -contains $op -or $op -eq 'newarr') { $e = [pscustomobject]@{ T = $false; O = $false } }
        elseif ($op -match '^(ldarg|ldloc)(\.[0-3]|\.s)?$') {
            $isT = ((Get-TcpkIlSlotKey $ins) -eq $slot)
            $e = [pscustomobject]@{ T = $isT; O = (-not $isT) }
        }
        else {
            # string concatenation keeps its inputs; any other call or load yields a new
            # value whose characters the guard no longer bounds
            $isCat = $false
            if ($op -eq 'call') {
                $cr = $ins.Operand -as [Mono.Cecil.MethodReference]
                $isCat = ($cr -and "$($cr.DeclaringType.FullName)" -eq 'System.String' -and "$($cr.Name)" -in 'Concat','Format')
            }
            if ($isCat) { $e = [pscustomobject]@{ T = $anyT; O = $anyO } }
            else        { $e = [pscustomobject]@{ T = $anyT; O = $true } }
        }
        $stack.Add($e)
    }
    if ($stack.Count -lt $operands) { return 'the sink arguments could not be mapped' }
    $base = $stack.Count - $operands + [int]$hasThis
    $seen = $false
    for ($q = 0; $q -lt $np; $q++) {
        $e = $stack[$base + $q]
        $pt = $null; try { $pt = $SinkRef.Parameters[$q].ParameterType } catch { }
        if (-not (Test-TcpkIlTypeCarriesText $pt)) { continue }
        if ($e.O) { return 'another non-constant value is passed to the sink' }
        if ($e.T) { $seen = $true }
    }
    if (-not $seen) { return 'the tested value is not the one passed to the sink' }

    # An allow-listed program file name is still attacker-chosen: whatever matches the
    # pattern on PATH runs. Same rule as the Process.Start(String) disqualifier, applied
    # to the file-name parameter of the other overloads and of ProcessStartInfo.
    $fileNameSink = $false
    try {
        $sd = "$($SinkRef.DeclaringType.FullName)"; $sn = "$($SinkRef.Name)"; $p0 = ''
        if ($np -gt 0) { $p0 = "$($SinkRef.Parameters[0].ParameterType.FullName)" }
        $fileNameSink = ($p0 -eq 'System.String') -and (
            ($sd -eq 'System.Diagnostics.Process' -and $sn -eq 'Start') -or
            ($sd -eq 'System.Diagnostics.ProcessStartInfo' -and $sn -in '.ctor','set_FileName'))
    } catch { $fileNameSink = $false }
    if ($fileNameSink -and $stack[$base].T) { return 'the tested value is the program file name, which an allow-list does not make safe' }
    return ''
}

# Stack effect of one instruction inside a sink's argument expressions, as @(pops,
# pushes), or $null for anything else: branches, returns and arithmetic end the replay.
function Get-TcpkIlStackEffect {
    param($Ins)
    $op = ''
    try { $op = "$($Ins.OpCode.Name)" } catch { return $null }
    # prefixes such as constrained. and tail.
    if ($op -eq 'nop' -or $op.EndsWith('.')) { return @(0, 0) }
    if ($script:TcpkIlConstLoads -contains $op -or $op -match '^ld(arg|loc)a?(\.[0-3]|\.s)?$' -or
        $op -in 'ldsfld','ldsflda','ldtoken','ldftn') { return @(0, 1) }
    if ($op -in 'ldfld','ldflda','ldlen','box','unbox','unbox.any','castclass','isinst','ldobj','newarr','ldvirtftn' -or
        $op -like 'conv.*' -or $op -like 'ldind.*') { return @(1, 1) }
    if ($op -eq 'dup') { return @(1, 2) }
    if ($op -like 'ldelem*') { return @(2, 1) }
    if ($op -like 'stelem*') { return @(3, 0) }
    if ($op -eq 'pop' -or $op -eq 'stsfld' -or $op -match '^st(loc|arg)') { return @(1, 0) }
    if ($op -eq 'stfld') { return @(2, 0) }
    if ($op -in 'call','callvirt','newobj') {
        $r = $Ins.Operand -as [Mono.Cecil.MethodReference]
        if ($null -eq $r) { return $null }
        $pc = $r.Parameters.Count
        if ($op -eq 'newobj') { return @($pc, 1) }
        if ($r.HasThis -and -not $r.ExplicitThis) { $pc++ }
        $push = 1
        if ("$($r.ReturnType.FullName)" -eq 'System.Void') { $push = 0 }
        return @($pc, $push)
    }
    return $null
}

# Can a sink parameter of this type carry attacker text? Strings, objects, chars,
# pointers, collections, streams, generics and anything unresolved can. A connection,
# transaction, encoding, enum or number cannot.
function Test-TcpkIlTypeCarriesText {
    param($Type)
    if ($null -eq $Type) { return $true }
    if ($Type -is [Mono.Cecil.TypeSpecification] -or $Type -is [Mono.Cecil.GenericParameter]) { return $true }
    $fn = ''
    try { $fn = "$($Type.FullName)" } catch { return $true }
    if (-not $fn) { return $true }
    return ($fn -match '^System\.(String|Object|Char|IntPtr|UIntPtr|Uri|Text\.StringBuilder|I[A-Z]\w*)$' -or
            $fn -match '^System\.(Collections|IO|Xml)\.')
}

function Get-TcpkCallsiteUsage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$DllPath,
        [Parameter(Mandatory)][string]$TypeFragment,
        [string]$MethodName,
        [switch]$Injection,
        [switch]$MethodOnly,   # match by the called METHOD name (any declaring type) -- for P/Invoke sinks
        [int]$Max = 60
    )
    if (-not (Initialize-TcpkCecil)) { return $null }
    if (-not (Test-Path -LiteralPath $DllPath)) { return $null }
    $asm = $null
    $asm = Get-TcpkCecilAssembly $DllPath
    if ($null -eq $asm) { return $null }

    # interprocedural taint backbone: methods that read external input and return it,
    # so a sink fed by the result of such a method (possibly several hops away) is
    # recognised as tainted. Computed once per assembly and cached.
    $key = $DllPath; try { $key = (Resolve-Path -LiteralPath $DllPath -ErrorAction Stop).Path } catch { }
    $taintedReturning = $null
    try { $taintedReturning = Get-TcpkTaintedReturningMethods -Asm $asm -Key $key } catch { }
    if ($null -eq $taintedReturning) { $taintedReturning = New-Object 'System.Collections.Generic.HashSet[string]' }
    # cross-assembly: union sibling DLLs' tainted-returning methods so a source in a helper
    # assembly that reaches a sink here is recognised. Additive (merged into a fresh set so
    # the per-assembly cache is never mutated); only ADDS taint, never removes a verdict.
    try {
        $dir = Split-Path -Parent $key
        if ($dir) {
            $cross = Get-TcpkCrossAsmTaintedReturning -Dir $dir
            if ($cross -and $cross.Count) {
                $merged = New-Object 'System.Collections.Generic.HashSet[string]'
                foreach ($x in $taintedReturning) { [void]$merged.Add($x) }
                foreach ($x in $cross) { [void]$merged.Add($x) }
                $taintedReturning = $merged
            }
        }
    } catch { }
    # cross-method carrier: fields that hold external input (set in one method, read in
    # another). Built once per assembly and cached.
    $taintedFields = $null
    try { $taintedFields = Get-TcpkTaintedFields -Asm $asm -Key $key } catch { }
    if ($null -eq $taintedFields) { $taintedFields = New-Object 'System.Collections.Generic.HashSet[string]' }

    $callOps = @('call','callvirt','newobj')
    $refOps  = @('call','callvirt','newobj','ldftn','ldvirtftn')
    $typeRx   = "(?i)$([regex]::Escape($TypeFragment))"
    $methodRx = if ($MethodName) { "(?i)$([regex]::Escape($MethodName))" } else { $null }
    $entry = $null; try { $entry = $asm.MainModule.EntryPoint } catch { }
    $handlerRx = '^(On[A-Z]|.*_(Click|Load|Closing|Closed|Changed|Tick|SelectionChanged|TextChanged)$|Handle|btn|Button_|Page_|Window_|Execute$|CanExecute$)'

    try {
        $allMethods = New-Object 'System.Collections.Generic.List[object]'
        $called = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($t in $asm.MainModule.GetTypes()) {
            foreach ($m in $t.Methods) {
                $allMethods.Add([pscustomobject]@{ T = $t; M = $m })
                if (-not $m.HasBody) { continue }
                foreach ($ins in $m.Body.Instructions) {
                    if ($refOps -notcontains $ins.OpCode.Name) { continue }
                    $r = $ins.Operand -as [Mono.Cecil.MethodReference]
                    if ($r) { [void]$called.Add($r.FullName) }
                }
            }
        }

        $sites = New-Object 'System.Collections.Generic.List[object]'
        foreach ($pair in $allMethods) {
            $t = $pair.T; $m = $pair.M
            if (-not $m.HasBody) { continue }
            $instrs = @($m.Body.Instructions)

            # Does this method pull from a known external-input source? (taint signal)
            $methodHasSource = $false
            foreach ($ci in $instrs) {
                if ($callOps -notcontains $ci.OpCode.Name) { continue }
                $cr = $ci.Operand -as [Mono.Cecil.MethodReference]
                if ($cr -and ("$($cr.DeclaringType.FullName)::$($cr.Name)" -match $script:TcpkIlSourceApiRx)) { $methodHasSource = $true; break }
            }

            # reachability is a property of the method, not the call site -- compute once
            $reachMethod = $m.IsPublic -or $m.IsVirtual -or ($entry -and $entry -eq $m) -or
                           $called.Contains($m.FullName) -or ("$($m.Name)" -match $handlerRx)
            # interprocedural tainted locals, computed lazily on the first injection sink
            $taintedLocals = $null

            for ($i = 0; $i -lt $instrs.Count; $i++) {
                $ins = $instrs[$i]
                if ($callOps -notcontains $ins.OpCode.Name) { continue }
                $mref = $ins.Operand -as [Mono.Cecil.MethodReference]
                if ($null -eq $mref) { continue }
                if ($MethodOnly) {
                    if ("$($mref.Name)" -notmatch $typeRx) { continue }
                } else {
                    if ("$($mref.DeclaringType.FullName)" -notmatch $typeRx) { continue }
                    if ($methodRx -and ("$($mref.Name)" -notmatch $methodRx)) { continue }
                }

                $reach = $reachMethod

                $argKind = 'n/a'
                if ($Injection) {
                    if ($null -eq $taintedLocals) {
                        $taintedLocals = Get-TcpkMethodTaintedLocals -Instrs $instrs -Reachable ([bool]$reachMethod) -TaintedReturning $taintedReturning -TaintedFields $taintedFields -Variables $m.Body.Variables
                    }
                    $nargs = 0; try { $nargs = $mref.Parameters.Count } catch { }
                    $seenDyn = $false; $seenConst = $false; $sawParam = $false
                    $sawTaintLocal = $false; $sawSourceCall = $false; $sawTaintField = $false; $win = 0
                    for ($j = $i - 1; $j -ge 0 -and $win -lt ($nargs + 5); $j--) {
                        $op = $instrs[$j].OpCode.Name
                        if ($op -eq 'nop' -or $op -eq 'dup' -or $op -like 'conv.*' -or $op -eq 'box') { continue }
                        if ($script:TcpkIlDynLoads -contains $op) {
                            $seenDyn = $true; $win++
                            # a parameter load (not ldarg.0/'this') = caller-supplied input
                            if ($op -in 'ldarg.1','ldarg.2','ldarg.3','ldarg.s','ldarg') { $sawParam = $true }
                            # interprocedural: the arg is a local that holds external input
                            elseif ($op -like 'ldloc*') {
                                $li2 = Get-TcpkIlLocalIndex $instrs[$j]
                                if ($li2 -ge 0 -and $taintedLocals.Contains($li2)) { $sawTaintLocal = $true }
                            }
                            # inline: the arg is the direct result of a source / tainted-returning call
                            elseif ($op -in 'call','callvirt') {
                                $cr2 = $instrs[$j].Operand -as [Mono.Cecil.MethodReference]
                                if ($cr2 -and ("$($cr2.DeclaringType.FullName)::$($cr2.Name)" -match $script:TcpkIlSourceApiRx -or $taintedReturning.Contains("$($cr2.FullName)"))) { $sawSourceCall = $true }
                            }
                            # interprocedural: the arg is a field that holds external input
                            # (set in another method -- the classic cross-method carrier)
                            elseif ($op -in 'ldfld','ldsfld') {
                                $fr3 = $instrs[$j].Operand -as [Mono.Cecil.FieldReference]
                                if ($fr3 -and $taintedFields.Contains("$($fr3.FullName)")) { $sawTaintField = $true }
                            }
                            continue
                        }
                        if ($script:TcpkIlConstLoads -contains $op) { $seenConst = $true; $win++; continue }
                        # a store / branch / return marks a statement boundary
                        if ($op -match '^(st|br|ret|leave|switch|throw|endfinally)') { break }
                    }
                    if ($seenDyn) {
                        # tainted = external input plausibly reaches the sink: the method reads
                        # an external source; a tainted local, a tainted field, or a source /
                        # tainted-returning call result feeds the sink (interprocedural); or a
                        # reachable method's own parameter feeds it. Otherwise 'dynamic'.
                        $tainted = $methodHasSource -or $sawSourceCall -or $sawTaintLocal -or $sawTaintField -or ($sawParam -and $reachMethod)
                        $argKind = if ($tainted) { 'tainted' } else { 'dynamic' }
                    }
                    elseif ($seenConst) { $argKind = 'constant' }
                    else { $argKind = 'unknown' }
                }

                # Neutralizer pass. Only run on a TAINTED site: a constant or unknown
                # argument has nothing to neutralize, and skipping those keeps the extra
                # instruction walk off the common path. Materialised to plain strings here
                # because the Cecil assembly is disposed at the audit boundary and these
                # objects outlive it.
                $neutKind = 'none'; $neutName = ''; $neutDetail = ''
                if ($argKind -eq 'tainted') {
                    $nz = $null
                    try { $nz = Get-TcpkIlNeutralizer -Instrs $instrs -SinkIndex $i -SinkRef $mref } catch { $nz = $null }
                    if ($nz) {
                        $neutKind   = "$($nz.Kind)"
                        $neutName   = "$($nz.Name)"
                        $neutDetail = "$($nz.Detail)"
                    }
                }

                $sites.Add([pscustomobject]@{
                    Enclosing       = "$($t.FullName)::$($m.Name)"
                    Reachable       = [bool]$reach
                    ArgKind         = $argKind
                    Target          = "$($mref.DeclaringType.Name)::$($mref.Name)"
                    NeutralizerKind = $neutKind
                    Neutralizer     = $neutName
                    NeutralizerNote = $neutDetail
                })
                if ($sites.Count -ge $Max) { break }
            }
            if ($sites.Count -ge $Max) { break }
        }

        $tnt = @($sites | Where-Object { $_.ArgKind -eq 'tainted' }).Count
        $dyn = @($sites | Where-Object { $_.ArgKind -in 'dynamic','tainted' }).Count
        $con = @($sites | Where-Object { $_.ArgKind -eq 'constant' }).Count
        # A tainted site counts as neutralized only when the guard was actually proven.
        # AllTaintedNeutralized is the one that can safely demote a finding: it requires
        # EVERY tainted site to be guarded, so one unguarded path keeps the finding at full
        # severity even when a sibling call site is clean.
        $ntz = @($sites | Where-Object { $_.ArgKind -eq 'tainted' -and $_.NeutralizerKind -ne 'none' }).Count
        return [pscustomobject]@{
            CallSiteCount         = $sites.Count
            AnyReachable          = [bool](@($sites | Where-Object { $_.Reachable }).Count)
            AnyDynamic            = [bool]$dyn
            AnyTainted            = [bool]$tnt
            AllConstant           = ($sites.Count -gt 0 -and $dyn -eq 0 -and $con -gt 0)
            AnyNeutralized        = [bool]$ntz
            AllTaintedNeutralized = ($tnt -gt 0 -and $ntz -eq $tnt)
            Sites                 = $sites.ToArray()
        }
    } finally {
        # $asm is cached by Get-TcpkCecilAssembly; disposed at the audit boundary
        # (Clear-TcpkCecilCache) -- do NOT dispose here or the next sink reuses a dead handle.
    }
}

# Unbalanced impersonation from IL. A thick-client helper service that impersonates its IPC
# client and does not revert on every exit path keeps the (attacker-influenced) client token
# on the thread after a return or a thrown exception -- a local privilege-escalation class.
# SOUND SUBSET without executing: for each method that calls a MANUAL-revert impersonation
# sink (ImpersonateNamedPipeClient / ImpersonateLoggedOnUser / SetThreadToken), if NO revert
# appears ANYWHERE in the same body (RevertToSelf, or WindowsImpersonationContext.Undo/Dispose)
# and no auto-reverting wrapper is used (WindowsIdentity.RunImpersonated, or WindowsIdentity.
# Impersonate() in a using, which compiles to a finally{Dispose}), the method reverts on no
# path of its own. Emitted Inferred, not Confirmed: a method could delegate the revert to a
# callee/caller (cross-method), which this single-body view cannot see -- so it is a strong
# lead to confirm, not proof. Reads only call targets (no constant/stack analysis).
function Get-TcpkImpersonationVerdicts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$DllPath)
    if (-not (Initialize-TcpkCecil)) { return @() }
    if (-not (Test-Path -LiteralPath $DllPath)) { return @() }
    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($DllPath) } catch { return @() }
    $fileName = Split-Path -Leaf $DllPath
    $out = New-Object 'System.Collections.Generic.List[object]'
    try {
        foreach ($t in $asm.MainModule.GetTypes()) {
            foreach ($m in $t.Methods) {
                if (-not $m.HasBody) { continue }
                $sinkIns = $null; $sinkName = ''; $hasRevert = $false; $autoRevert = $false
                foreach ($ins in $m.Body.Instructions) {
                    $opn = $ins.OpCode.Name
                    if ($opn -ne 'call' -and $opn -ne 'callvirt' -and $opn -ne 'newobj') { continue }
                    $mref = $ins.Operand -as [Mono.Cecil.MethodReference]
                    if ($null -eq $mref) { continue }
                    $n = "$($mref.Name)"; $dt = "$($mref.DeclaringType.FullName)"
                    if ($n -eq 'ImpersonateNamedPipeClient' -or $n -eq 'ImpersonateLoggedOnUser' -or $n -eq 'SetThreadToken') {
                        if ($null -eq $sinkIns) { $sinkIns = $ins; $sinkName = $n }
                    }
                    # RevertToSelf is the definitive native revert. Undo/Dispose count ONLY on the
                    # managed impersonation context (a random unrelated .Dispose must not suppress).
                    if ($n -eq 'RevertToSelf') { $hasRevert = $true }
                    elseif (($n -eq 'Undo' -or $n -eq 'Dispose') -and $dt -match 'ImpersonationContext|SafeAccessTokenHandle') { $hasRevert = $true }
                    if ($n -eq 'RunImpersonated' -or $n -eq 'RunImpersonatedAsync' -or ($n -eq 'Impersonate' -and $dt -match 'WindowsIdentity')) { $autoRevert = $true }
                }
                if (-not $sinkIns -or $hasRevert -or $autoRevert) { continue }
                $back = New-Object 'System.Collections.Generic.List[object]'
                $p = $sinkIns; $c = 0
                while ($p -and $c -lt 4) { $back.Insert(0, $p); $p = $p.Previous; $c++ }
                $snip = New-Object 'System.Collections.Generic.List[string]'
                foreach ($bi in $back) {
                    $bo = if ($null -ne $bi.Operand) { " $($bi.Operand)" } else { '' }
                    $snip.Add(("  {0,-12}{1}" -f $bi.OpCode.Name, $bo))
                }
                $ns  = if ($t.Namespace) { $t.Namespace } else { '(global namespace)' }
                $tok = '0x{0:X8}' -f $m.MetadataToken.ToInt32()
                $out.Add([pscustomobject]@{
                    File = $fileName; Assembly = $asm.MainModule.Name; Namespace = $ns
                    Type = $t.FullName; Method = $m.Name; Token = $tok; Sink = $sinkName
                    Il = ($snip -join "`n")
                })
            }
        }
        return $out.ToArray()
    } finally {
        if ($asm) { $asm.Dispose() }
    }
}

# Handle-inheritance leak from IL. A process that spawns a less-trusted child with blanket
# handle inheritance leaks every inheritable handle it holds into that child. Two constant-
# readable shapes, each proven the same single-slot-back way Get-TcpkXxeVerdicts reads a setter
# argument (the value is the instruction immediately before the call/stfld):
#   * SetHandleInformation(h, dwMask, dwFlags): dwFlags is the last pushed arg. Flag
#     HANDLE_FLAG_INHERIT = 0x1 being SET turns inheritance ON. If dwMask also has 0x1 the
#     call definitely changes the inherit bit -> Confirmed (IL); mask unknown -> Inferred.
#   * A marshalled SECURITY_ATTRIBUTES whose bInheritHandle field is stored a non-zero
#     constant (TRUE) -> Confirmed (IL). A zero store is the explicit-FALSE safe case, skipped.
# A runtime-computed value (not a literal) yields $null and is never emitted (no false positive).
function Get-TcpkHandleInheritVerdicts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$DllPath)
    if (-not (Initialize-TcpkCecil)) { return @() }
    if (-not (Test-Path -LiteralPath $DllPath)) { return @() }
    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($DllPath) } catch { return @() }
    $fileName = Split-Path -Leaf $DllPath
    $out = New-Object 'System.Collections.Generic.List[object]'
    try {
        foreach ($t in $asm.MainModule.GetTypes()) {
            foreach ($m in $t.Methods) {
                if (-not $m.HasBody) { continue }
                foreach ($ins in $m.Body.Instructions) {
                    $opn = $ins.OpCode.Name
                    $kind = $null; $conf = $null; $reason = $null
                    if ($opn -eq 'call' -or $opn -eq 'callvirt') {
                        $mref = $ins.Operand -as [Mono.Cecil.MethodReference]
                        if ($null -eq $mref -or "$($mref.Name)" -notmatch '^SetHandleInformation') { continue }
                        $fi = $ins.Previous
                        while ($fi -and $fi.OpCode.Name -eq 'nop') { $fi = $fi.Previous }
                        $flags = Get-TcpkIlI4Value $fi
                        if ($null -eq $flags -or ($flags -band 1) -ne 1) { continue }
                        $mi = if ($fi) { $fi.Previous } else { $null }
                        while ($mi -and $mi.OpCode.Name -eq 'nop') { $mi = $mi.Previous }
                        $mask = Get-TcpkIlI4Value $mi
                        $conf = if ($null -ne $mask -and ($mask -band 1) -eq 1) { 'Confirmed (IL)' } else { 'Inferred' }
                        $kind = 'sethandleinformation-inherit'
                        $reason = "SetHandleInformation sets HANDLE_FLAG_INHERIT (dwFlags bit 0x1); the handle becomes inheritable by child processes."
                    } elseif ($opn -eq 'stfld') {
                        $fref = $ins.Operand -as [Mono.Cecil.FieldReference]
                        if ($null -eq $fref -or "$($fref.Name)" -notmatch '^(bInheritHandle|InheritHandle)$') { continue }
                        $vi = $ins.Previous
                        while ($vi -and $vi.OpCode.Name -eq 'nop') { $vi = $vi.Previous }
                        $v = Get-TcpkIlI4Value $vi
                        if ($null -eq $v -or $v -eq 0) { continue }
                        $conf = 'Confirmed (IL)'
                        $kind = 'security-attributes-inherit'
                        $reason = "SECURITY_ATTRIBUTES.$($fref.Name) is set to a non-zero constant (TRUE): handles are inheritable by a spawned child."
                    } else { continue }
                    if (-not $kind) { continue }
                    $back = New-Object 'System.Collections.Generic.List[object]'
                    $p = $ins; $c = 0
                    while ($p -and $c -lt 4) { $back.Insert(0, $p); $p = $p.Previous; $c++ }
                    $snip = New-Object 'System.Collections.Generic.List[string]'
                    foreach ($bi in $back) {
                        $bo = if ($null -ne $bi.Operand) { " $($bi.Operand)" } else { '' }
                        $snip.Add(("  {0,-12}{1}" -f $bi.OpCode.Name, $bo))
                    }
                    $ns  = if ($t.Namespace) { $t.Namespace } else { '(global namespace)' }
                    $tok = '0x{0:X8}' -f $m.MetadataToken.ToInt32()
                    $out.Add([pscustomobject]@{
                        File = $fileName; Assembly = $asm.MainModule.Name; Namespace = $ns
                        Type = $t.FullName; Method = $m.Name; Token = $tok
                        Kind = $kind; Confidence = $conf; Reason = $reason; Il = ($snip -join "`n")
                    })
                }
            }
        }
        return $out.ToArray()
    } finally {
        if ($asm) { $asm.Dispose() }
    }
}

# Executable + writable (RWX) virtual-memory allocation from IL. Allocating or re-protecting a
# region as PAGE_EXECUTE_READWRITE (0x40) or PAGE_EXECUTE_WRITECOPY (0x80) defeats W^X / DEP for
# that region: a later write primitive lands directly in executable memory. A text scan sees the
# API name but not the protection constant, so it cannot tell RWX from a safe RW-then-RX split and
# would fire on every VirtualAlloc. This reads the ACTUAL flProtect argument.
#   VirtualAlloc(addr,size,allocType,flProtect)        -- flProtect is the LAST arg (slot -1)
#   VirtualAllocEx(hProc,addr,size,allocType,flProtect) -- flProtect is the LAST arg (slot -1)
#   VirtualProtect(addr,size,flNewProtect,lpflOld)     -- flNewProtect is slot -2 (lpflOld is last)
#   VirtualProtectEx(hProc,addr,size,flNewProtect,lpflOld) -- flNewProtect is slot -2
# Positional reading is only sound when the intervening argument is a single leaf load, so the
# VirtualProtect path requires the last (lpflOld) load to be a leaf; otherwise it SKIPS (no FP).
# A computed (non-literal) flProtect yields $null and is skipped as well.
function Get-TcpkRwxMemoryVerdicts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$DllPath)
    if (-not (Initialize-TcpkCecil)) { return @() }
    if (-not (Test-Path -LiteralPath $DllPath)) { return @() }
    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($DllPath) } catch { return @() }
    $fileName = Split-Path -Leaf $DllPath
    $out = New-Object 'System.Collections.Generic.List[object]'
    try {
        foreach ($t in $asm.MainModule.GetTypes()) {
            foreach ($m in $t.Methods) {
                if (-not $m.HasBody) { continue }
                foreach ($ins in $m.Body.Instructions) {
                    $opn = $ins.OpCode.Name
                    if ($opn -ne 'call' -and $opn -ne 'callvirt') { continue }
                    $mref = $ins.Operand -as [Mono.Cecil.MethodReference]
                    if ($null -eq $mref) { continue }
                    $api = "$($mref.Name)"
                    $isAlloc   = $api -match '^VirtualAlloc(Ex)?$'
                    $isProtect = $api -match '^VirtualProtect(Ex)?$'
                    if (-not ($isAlloc -or $isProtect)) { continue }

                    # Locate the flProtect / flNewProtect load by position (skipping nop).
                    $p1 = $ins.Previous
                    while ($p1 -and $p1.OpCode.Name -eq 'nop') { $p1 = $p1.Previous }
                    $flagIns = $null
                    if ($isAlloc) {
                        $flagIns = $p1                       # flProtect is the last argument
                    } else {
                        # VirtualProtect: last arg is lpflOldProtect. Only trust the positional read
                        # when it is a single leaf load; then flNewProtect is the slot before it.
                        if ($p1 -and ($p1.OpCode.Name -match $script:TcpkIlLeafLoadRx)) {
                            $p2 = $p1.Previous
                            while ($p2 -and $p2.OpCode.Name -eq 'nop') { $p2 = $p2.Previous }
                            $flagIns = $p2
                        }
                    }
                    $prot = Get-TcpkIlI4Value $flagIns
                    if ($null -eq $prot) { continue }        # computed / non-literal -> skip, no FP
                    if (($prot -ne 0x40) -and ($prot -ne 0x80)) { continue }

                    $protName = if ($prot -eq 0x40) { 'PAGE_EXECUTE_READWRITE' } else { 'PAGE_EXECUTE_WRITECOPY' }
                    $verb = if ($isAlloc) { 'allocates' } else { 're-protects' }
                    $reason = "$api $verb memory as $protName (0x{0:X2}): the region is writable AND executable, defeating W^X/DEP for it." -f $prot

                    $back = New-Object 'System.Collections.Generic.List[object]'
                    $p = $ins; $c = 0
                    while ($p -and $c -lt 5) { $back.Insert(0, $p); $p = $p.Previous; $c++ }
                    $snip = New-Object 'System.Collections.Generic.List[string]'
                    foreach ($bi in $back) {
                        $bo = if ($null -ne $bi.Operand) { " $($bi.Operand)" } else { '' }
                        $snip.Add(("  {0,-12}{1}" -f $bi.OpCode.Name, $bo))
                    }
                    $ns  = if ($t.Namespace) { $t.Namespace } else { '(global namespace)' }
                    $tok = '0x{0:X8}' -f $m.MetadataToken.ToInt32()
                    $out.Add([pscustomobject]@{
                        File = $fileName; Assembly = $asm.MainModule.Name; Namespace = $ns
                        Type = $t.FullName; Method = $m.Name; Token = $tok
                        Api = $api; Protection = $protName
                        Kind = 'rwx-memory'; Confidence = 'Confirmed (IL)'; Reason = $reason; Il = ($snip -join "`n")
                    })
                }
            }
        }
        return $out.ToArray()
    } finally {
        if ($asm) { $asm.Dispose() }
    }
}

# Serializable type carrying a DataSet / DataTable field (the CA2352/2354/2362 gadget). A
# System.Data.DataSet or DataTable reconstructs arbitrary types from its serialized XML schema,
# so a serializable object graph that contains one is a deserialization RCE gadget EVEN WITHOUT
# TypeNameHandling or a custom binder -- the deser detectors that key on the serializer/binder
# miss it, because the dangerous part is the DATA MODEL, not the serializer call. This reads the
# type's attributes and field/property signatures from metadata (no dataflow): a type that is
# serialization-exposed ([Serializable], ISerializable, [DataContract], [XmlRoot]/[XmlType]) and
# declares a member of exactly System.Data.DataSet or System.Data.DataTable. Exact type match
# keeps it low-FP; a member whose value comes from trusted code is still a gadget once the type
# is deserialized from an attacker-controlled stream, which is the condition to confirm.
function Get-TcpkSerializableDataSetVerdicts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$DllPath)
    if (-not (Initialize-TcpkCecil)) { return @() }
    if (-not (Test-Path -LiteralPath $DllPath)) { return @() }
    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($DllPath) } catch { return @() }
    $fileName = Split-Path -Leaf $DllPath
    $out = New-Object 'System.Collections.Generic.List[object]'
    $dangerous = @('System.Data.DataSet', 'System.Data.DataTable')
    $serAttrs  = @(
        'System.Runtime.Serialization.DataContractAttribute',
        'System.Runtime.Serialization.CollectionDataContractAttribute',
        'System.Xml.Serialization.XmlRootAttribute',
        'System.Xml.Serialization.XmlTypeAttribute',
        'System.Runtime.Serialization.CollectionDataContractAttribute'
    )
    try {
        foreach ($t in $asm.MainModule.GetTypes()) {
            # Is the type exposed to a serializer?
            $exposure = $null
            if ($t.IsSerializable) { $exposure = '[Serializable]' }
            if (-not $exposure) {
                try {
                    foreach ($i in $t.Interfaces) {
                        if ("$($i.InterfaceType.FullName)" -eq 'System.Runtime.Serialization.ISerializable') { $exposure = 'ISerializable'; break }
                    }
                } catch { }
            }
            if (-not $exposure -and $t.HasCustomAttributes) {
                foreach ($ca in $t.CustomAttributes) {
                    $an = ''
                    try { $an = "$($ca.AttributeType.FullName)" } catch { continue }
                    if ($serAttrs -contains $an) { $exposure = ($an -split '\.')[-1] -replace 'Attribute$',''; $exposure = "[$exposure]"; break }
                }
            }
            if (-not $exposure) { continue }

            # Does it declare a DataSet / DataTable member?
            $hits = New-Object 'System.Collections.Generic.List[string]'
            try {
                foreach ($fld in $t.Fields) {
                    if ($fld.IsStatic) { continue }
                    $ft = "$($fld.FieldType.FullName)"
                    if ($dangerous -contains $ft) { $hits.Add("field $($fld.Name) : $ft") }
                }
            } catch { }
            try {
                foreach ($prop in $t.Properties) {
                    $pt = "$($prop.PropertyType.FullName)"
                    if ($dangerous -contains $pt) { $hits.Add("property $($prop.Name) : $pt") }
                }
            } catch { }
            if ($hits.Count -eq 0) { continue }

            $ns  = if ($t.Namespace) { $t.Namespace } else { '(global namespace)' }
            $tok = '0x{0:X8}' -f $t.MetadataToken.ToInt32()
            $out.Add([pscustomobject]@{
                File = $fileName; Assembly = $asm.MainModule.Name; Namespace = $ns
                Type = $t.FullName; Token = $tok; Exposure = $exposure
                Members = ($hits -join '; ')
                Kind = 'serializable-dataset-gadget'; Confidence = 'Inferred'
            })
        }
        return $out.ToArray()
    } finally {
        if ($asm) { $asm.Dispose() }
    }
}

# Named-pipe server with no FILE_FLAG_FIRST_PIPE_INSTANCE from IL. A server that creates a
# fixed-named pipe without that flag (0x00080000 in dwOpenMode) lets a low-privilege process
# pre-create the pipe first and capture the server's first client (squatting / spoofing).
# A text scan cannot prove the NEGATIVE: FILE_FLAG_FIRST_PIPE_INSTANCE is a numeric immediate,
# never a string, so flagging on the API name alone would fire on every pipe server. This
# reads the ACTUAL dwOpenMode argument. CreateNamedPipe's dwOpenMode is argument index 1 of 8;
# reading the Nth argument by position is only sound when every argument is a single leaf load
# (a constant / ldstr / ldnull / ldloc / ldarg / ldsfld that pushes one value and pops none),
# so the instructions immediately before the call map 1:1 to the arguments. If any argument is
# a computed expression the mapping is ambiguous and this SKIPS (no false positive). It also
# requires a fixed literal pipe name (ldstr), since a random/GUID name is not squattable.
$script:TcpkIlLeafLoadRx = '^(ldc\.i4(\.\w+)?|ldc\.i8|ldc\.r4|ldc\.r8|ldstr|ldnull|ldloc(\.\w+)?|ldloca(\.s)?|ldarg(\.\w+)?|ldarga(\.s)?|ldsfld|ldsflda|ldtoken|sizeof)$'
function Get-TcpkPipeFirstInstanceVerdicts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$DllPath)
    if (-not (Initialize-TcpkCecil)) { return @() }
    if (-not (Test-Path -LiteralPath $DllPath)) { return @() }
    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($DllPath) } catch { return @() }
    $fileName = Split-Path -Leaf $DllPath
    $FFPI = 0x00080000   # FILE_FLAG_FIRST_PIPE_INSTANCE
    $out = New-Object 'System.Collections.Generic.List[object]'
    try {
        foreach ($t in $asm.MainModule.GetTypes()) {
            foreach ($m in $t.Methods) {
                if (-not $m.HasBody) { continue }
                foreach ($ins in $m.Body.Instructions) {
                    $opn = $ins.OpCode.Name
                    if ($opn -ne 'call' -and $opn -ne 'callvirt') { continue }
                    $mref = $ins.Operand -as [Mono.Cecil.MethodReference]
                    if ($null -eq $mref -or "$($mref.Name)" -notmatch '^CreateNamedPipe') { continue }
                    $np = 0; try { $np = [int]$mref.Parameters.Count } catch { $np = 0 }
                    if ($np -lt 8) { continue }   # trust only the real 8-arg CreateNamedPipe(W) signature
                    # Collect the $np leaf loads immediately before the call; bail on any non-leaf.
                    $argList = New-Object 'System.Collections.Generic.List[object]'
                    $p = $ins.Previous
                    while ($p -and $argList.Count -lt $np) {
                        if ($p.OpCode.Name -eq 'nop') { $p = $p.Previous; continue }
                        if ($p.OpCode.Name -notmatch $script:TcpkIlLeafLoadRx) { break }
                        $argList.Insert(0, $p); $p = $p.Previous
                    }
                    if ($argList.Count -ne $np) { continue }   # arguments did not map 1:1 -> skip
                    $lpName = $argList[0]; $dwOpenMode = $argList[1]
                    if ($lpName.OpCode.Name -ne 'ldstr') { continue }   # fixed name only
                    $mode = Get-TcpkIlI4Value $dwOpenMode
                    if ($null -eq $mode) { continue }                   # open mode not an int literal
                    if (($mode -band $FFPI) -ne 0) { continue }         # flag present -> safe
                    $back = New-Object 'System.Collections.Generic.List[object]'
                    $q = $ins; $c = 0
                    while ($q -and $c -lt 5) { $back.Insert(0, $q); $q = $q.Previous; $c++ }
                    $snip = New-Object 'System.Collections.Generic.List[string]'
                    foreach ($bi in $back) {
                        $bo = if ($null -ne $bi.Operand) { " $($bi.Operand)" } else { '' }
                        $snip.Add(("  {0,-12}{1}" -f $bi.OpCode.Name, $bo))
                    }
                    $ns  = if ($t.Namespace) { $t.Namespace } else { '(global namespace)' }
                    $out.Add([pscustomobject]@{
                        File = $fileName; Assembly = $asm.MainModule.Name; Namespace = $ns
                        Type = $t.FullName; Method = $m.Name
                        Token = ('0x{0:X8}' -f $m.MetadataToken.ToInt32())
                        PipeName = "$($lpName.Operand)"; OpenMode = ('0x{0:X}' -f $mode)
                        Il = ($snip -join "`n")
                    })
                }
            }
        }
        return $out.ToArray()
    } finally {
        if ($asm) { $asm.Dispose() }
    }
}

# DLL search-path widening from IL. SetDllDirectory(lpPathName) inserts a directory into the
# DLL search order. The EMPTY-string form SetDllDirectory("") is the hardening call (it removes
# the current directory), so it is never flagged. A non-empty ROOTED path (C:\..., \\server\...)
# is a deliberate, usually-trusted directory and is skipped to avoid noise. A RELATIVE literal
# (plugins, ..\lib, .\x) is resolved against the current directory, which an attacker can often
# control, so a DLL planted there loads into the process -- that is the finding. The path is
# read single-slot-back (the ldstr immediately before the call), the same proven pattern the
# XXE / handle-inherit verdicts use; a non-literal argument is skipped (no false positive).
function Get-TcpkPInvokeImportVerdicts {
<#
.SYNOPSIS
    IL-accurate P/Invoke import reader. Returns a managed assembly's real DllImport declarations
    from its ImplMap/ModuleRef metadata (Mono.Cecil PInvokeInfo), NOT a source-style text scan.
.DESCRIPTION
    A compiled [DllImport("x.dll")] lowers to a pinvokeimpl flag + an ImplMap/ModuleRef entry, so
    the imported name is stored as a BARE string ("x.dll", no surrounding quotes) and the token
    "DllImport" is never emitted. A PE-text regex therefore matches zero real binaries; this reads
    the metadata instead. Native (unmanaged) PEs are not handled here -- Cecil cannot read them, so
    the caller gets an empty set for those (a native import-table parser would be a separate piece).
.OUTPUTS
    One summary object { Kind='summary'; File; HardenedSearch=[bool] } (HardenedSearch is true when
    the assembly imports SetDefaultDllDirectories), followed by one { Kind='import'; File; Type;
    Method; Module (lowercased imported dll); EntryPoint; SearchPaths; AsmDir; Managed=$true } per
    P/Invoke method.

    SearchPaths is the effective DefaultDllImportSearchPaths value as an [int]: the attribute on the
    method when it has one, otherwise the attribute on the assembly, otherwise $null (never a
    sentinel such as -1, so the caller tests presence with $null -ne). This is the documented
    precedence: the attribute on the individual platform invoke wins over the assembly one.
    AsmDir is the directory of the assembly, which the runtime probes by full path before the OS
    search when the AssemblyDirectory bit is set or no attribute is present.
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$DllPath)
    if (-not (Initialize-TcpkCecil)) { return @() }
    if (-not (Test-Path -LiteralPath $DllPath)) { return @() }
    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($DllPath) } catch { return @() }
    $fileName = Split-Path -Leaf $DllPath
    $asmDir   = ''
    try { $asmDir = [System.IO.Path]::GetDirectoryName($DllPath) } catch { $asmDir = '' }
    $imports  = New-Object 'System.Collections.Generic.List[object]'
    $hardened = $false

    # DefaultDllImportSearchPathsAttribute value from a Cecil CustomAttributes collection, or
    # $null. Read here, while $asm is open: the collection is lazily loaded from the image and is
    # not readable after Dispose. The enum argument comes back as its boxed Int32 value.
    $readSearchPaths = {
        param($attrs)
        if ($null -eq $attrs) { return $null }
        foreach ($ca in $attrs) {
            $tn = ''
            try { $tn = "$($ca.AttributeType.FullName)" } catch { continue }
            if ($tn -ne 'System.Runtime.InteropServices.DefaultDllImportSearchPathsAttribute') { continue }
            try {
                if ($ca.ConstructorArguments.Count -lt 1) { return $null }
                $v = $ca.ConstructorArguments[0].Value
                if ($null -ne $v -and $v.GetType().FullName -eq 'Mono.Cecil.CustomAttributeArgument') { $v = $v.Value }
                if ($null -eq $v) { return $null }
                return [int]$v
            } catch { return $null }
        }
        return $null
    }

    try {
        $asmSearch = $null
        try { $asmSearch = & $readSearchPaths $asm.CustomAttributes } catch { $asmSearch = $null }
        foreach ($t in $asm.MainModule.GetTypes()) {
            foreach ($m in $t.Methods) {
                if (-not $m.IsPInvokeImpl) { continue }
                $pi = $m.PInvokeInfo
                if ($null -eq $pi -or $null -eq $pi.Module) { continue }
                $mod   = "$($pi.Module.Name)"
                $entry = "$($pi.EntryPoint)"; if (-not $entry) { $entry = "$($m.Name)" }
                if ($entry -match '^SetDefaultDllDirectories') { $hardened = $true }
                $sp = $null
                try { if ($m.HasCustomAttributes) { $sp = & $readSearchPaths $m.CustomAttributes } } catch { $sp = $null }
                if ($null -eq $sp) { $sp = $asmSearch }
                $imports.Add([pscustomobject]@{
                    Kind = 'import'; File = $fileName; Type = $t.FullName; Method = "$($m.Name)"
                    Module = $mod.ToLowerInvariant(); EntryPoint = $entry
                    SearchPaths = $sp; AsmDir = $asmDir; Managed = $true
                })
            }
        }
        # Materialize to plain objects (summary first) BEFORE Dispose, so nothing holds a Cecil ref.
        $result = New-Object 'System.Collections.Generic.List[object]'
        $result.Add([pscustomobject]@{ Kind = 'summary'; File = $fileName; HardenedSearch = [bool]$hardened })
        foreach ($o in $imports) { $result.Add($o) }
        return $result.ToArray()
    } finally {
        if ($asm) { $asm.Dispose() }
    }
}

function Get-TcpkDllSearchWidenVerdicts {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$DllPath)
    if (-not (Initialize-TcpkCecil)) { return @() }
    if (-not (Test-Path -LiteralPath $DllPath)) { return @() }
    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($DllPath) } catch { return @() }
    $fileName = Split-Path -Leaf $DllPath
    $out = New-Object 'System.Collections.Generic.List[object]'
    try {
        foreach ($t in $asm.MainModule.GetTypes()) {
            foreach ($m in $t.Methods) {
                if (-not $m.HasBody) { continue }
                foreach ($ins in $m.Body.Instructions) {
                    $opn = $ins.OpCode.Name
                    if ($opn -ne 'call' -and $opn -ne 'callvirt') { continue }
                    $mref = $ins.Operand -as [Mono.Cecil.MethodReference]
                    if ($null -eq $mref -or "$($mref.Name)" -notmatch '^SetDllDirectory') { continue }
                    $arg = $ins.Previous
                    while ($arg -and $arg.OpCode.Name -eq 'nop') { $arg = $arg.Previous }
                    if ($null -eq $arg -or $arg.OpCode.Name -ne 'ldstr') { continue }   # literal paths only
                    $pathArg = "$($arg.Operand)"
                    if (-not $pathArg) { continue }                                     # "" removes CWD -> secure
                    $rooted = $false
                    try { $rooted = [System.IO.Path]::IsPathRooted($pathArg) } catch { $rooted = $false }
                    if ($rooted) { continue }                                           # absolute/trusted -> skip
                    $back = New-Object 'System.Collections.Generic.List[object]'
                    $q = $ins; $c = 0
                    while ($q -and $c -lt 4) { $back.Insert(0, $q); $q = $q.Previous; $c++ }
                    $snip = New-Object 'System.Collections.Generic.List[string]'
                    foreach ($bi in $back) {
                        $bo = if ($null -ne $bi.Operand) { " $($bi.Operand)" } else { '' }
                        $snip.Add(("  {0,-12}{1}" -f $bi.OpCode.Name, $bo))
                    }
                    $ns  = if ($t.Namespace) { $t.Namespace } else { '(global namespace)' }
                    $out.Add([pscustomobject]@{
                        File = $fileName; Assembly = $asm.MainModule.Name; Namespace = $ns
                        Type = $t.FullName; Method = $m.Name
                        Token = ('0x{0:X8}' -f $m.MetadataToken.ToInt32())
                        PathArg = $pathArg; Il = ($snip -join "`n")
                    })
                }
            }
        }
        return $out.ToArray()
    } finally {
        if ($asm) { $asm.Dispose() }
    }
}

# ---------------------------------------------------------------------------
# WHERE A LOAD CALL READS FROM. Used by Test-TcpkReflectionLoading for the dllload.* rules.
#
# For every call to a load API this rebuilds how the path argument is put together, from what the
# IL shows: a string literal, Path.Combine and String.Concat of parts, Environment.GetFolderPath with
# a constant folder, the application base directory, the location of the assembly itself, a variable
# read with Environment.GetEnvironmentVariable or expanded with ExpandEnvironmentVariables, an
# appSettings key, the temp directory, and the files a Directory.GetFiles / EnumerateFiles call
# lists. Nothing is resolved against the host here: the result is a tree of parts (a shape) that the
# check resolves for the loading account.
#
# HOW A VALUE IS FOLLOWED (data flow, not a pattern match):
#   - The instruction that pushed an argument is found by walking back from the call and counting
#     the stack effect of every instruction on the way. The walk gives up (the value is 'dynamic') at
#     an instruction a branch can jump to and at the start of an exception handler, where the stack
#     can come from more than one place, and at any instruction whose stack effect it does not know.
#   - A local is followed when the method stores it exactly once and never takes its address: every
#     load of it then reads what that one store wrote. A field is followed when the module stores it
#     exactly once and never takes its address. A parameter is not followed ('param').
#   - The element of a GetFiles array (ldelem) and the Current of an enumerator over a GetFiles or
#     EnumerateFiles result are files of that listing. A load whose argument is such an element loads
#     the files of that directory that match the pattern: the plugin-folder pattern, followed through
#     a foreach loop by the rules above, not guessed from the two calls being in one method.
#
# LOADER FACTS (documented .NET behaviour):
#   - Assembly.LoadFrom / LoadFile / UnsafeLoadFrom, AssemblyLoadContext.LoadFromAssemblyPath,
#     Activator.CreateInstanceFrom, AppDomain.CreateInstanceFrom(AndUnwrap) and AppDomain.ExecuteAssembly
#     load the file their path argument names.
#   - NativeLibrary.Load / TryLoad, AssemblyLoadContext.LoadUnmanagedDllFromPath and LoadLibrary load
#     the file a full path names. A bare name is searched for, which this does not follow.
#   - A DirectoryCatalog loads every file of its directory that matches its search pattern (*.dll when
#     none is given). A relative directory is taken relative to AppDomain.BaseDirectory.

$script:TcpkIlLoadSinkMap = @{
    'System.Reflection.Assembly::LoadFrom'                                = 'file'
    'System.Reflection.Assembly::LoadFile'                                = 'file'
    'System.Reflection.Assembly::UnsafeLoadFrom'                          = 'file'
    'System.Runtime.Loader.AssemblyLoadContext::LoadFromAssemblyPath'     = 'file'
    'System.Activator::CreateInstanceFrom'                                = 'file'
    'System.AppDomain::CreateInstanceFrom'                                = 'file'
    'System.AppDomain::CreateInstanceFromAndUnwrap'                       = 'file'
    'System.AppDomain::ExecuteAssembly'                                   = 'file'
    'System.Runtime.Loader.AssemblyLoadContext::LoadUnmanagedDllFromPath' = 'native'
    'System.Runtime.InteropServices.NativeLibrary::Load'                  = 'native'
    'System.Runtime.InteropServices.NativeLibrary::TryLoad'               = 'native'
    'System.ComponentModel.Composition.Hosting.DirectoryCatalog::.ctor'   = 'dir'
    # Bytes or an assembly name, no path (left out of path resolution), and registered resolvers:
    # listed for the inventory only.
    'System.Reflection.Assembly::Load'                                    = 'bytes'
    'System.AppDomain::Load'                                              = 'bytes'
    'System.AppDomain::add_AssemblyResolve'                               = 'handler'
    'System.Runtime.Loader.AssemblyLoadContext::add_Resolving'            = 'handler'
}
# P/Invoke entry points that load a native file by path or add a directory to the DLL search.
$script:TcpkIlPinvokeLoadRx = '^(LoadLibrary(Ex)?[AW]?|LoadPackagedLibrary|SetDllDirectory[AW]?|AddDllDirectory)$'
# Calls that write a file: the value is the index among the System.String parameters of the path written.
$script:TcpkIlWriteSinkMap = @{
    'System.IO.File::WriteAllBytes' = 0; 'System.IO.File::Create' = 0; 'System.IO.File::OpenWrite' = 0
    'System.IO.File::Copy' = 1; 'System.IO.File::Move' = 1; 'System.IO.FileStream::.ctor' = 0
}
$script:TcpkIlListingApis = @{
    'System.IO.Directory::GetFiles' = 1; 'System.IO.Directory::EnumerateFiles' = 1
    'System.IO.Directory::GetFileSystemEntries' = 1; 'System.IO.Directory::EnumerateFileSystemEntries' = 1
    'System.IO.DirectoryInfo::GetFiles' = 1; 'System.IO.DirectoryInfo::EnumerateFiles' = 1
}
# Method names the site scan looks at at all. A call whose method name is not here is skipped before
# anything else is computed, which keeps the scan of a large assembly cheap.
$script:TcpkIlLoadScanNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
foreach ($n in 'LoadFrom', 'LoadFile', 'UnsafeLoadFrom', 'LoadFromAssemblyPath', 'CreateInstanceFrom', 'CreateInstanceFromAndUnwrap',
               'ExecuteAssembly', 'LoadUnmanagedDllFromPath', 'Load', 'TryLoad', '.ctor', 'add_AssemblyResolve', 'add_Resolving',
               'WriteAllBytes', 'Create', 'OpenWrite', 'Copy', 'Move', 'GetFiles', 'EnumerateFiles', 'GetFileSystemEntries', 'EnumerateFileSystemEntries') {
    [void]$script:TcpkIlLoadScanNames.Add($n)
}
# A check of the file before it is loaded: its signature, its strong name or its public key.
$script:TcpkIlVerifyRx = '(X509Certificate::CreateFromSignedFile|AssemblyName::GetPublicKeyToken|AssemblyName::GetAssemblyName|::WinVerifyTrust|::StrongNameSignatureVerification(Ex)?|SignedCms::CheckSignature)$'

# "Declaring.Type::Name" of a call target, generic arguments of the type left out.
function Get-TcpkIlMethodKey {
    param($Ref)
    $dt = $Ref.DeclaringType
    if ($dt -is [Mono.Cecil.GenericInstanceType]) { $dt = $dt.ElementType }
    return "$($dt.FullName)::$($Ref.Name)"
}

# One node of a path shape. K kind, V value, C child shapes. Plain strings only, so it outlives Dispose.
function New-TcpkIlShape {
    param([string]$K, [string]$V = '', [object[]]$C = @())
    [pscustomobject]@{ K = $K; V = $V; C = @($C) }
}

# Stack effect @(pop, push) for the backward walk: Get-TcpkIlStackEffect plus conditional branches
# and arithmetic. $null for anything else, which ends the walk.
function Get-TcpkIlArgEffect {
    param($Ins)
    $e = Get-TcpkIlStackEffect $Ins
    if ($null -ne $e) { return $e }
    $op = "$($Ins.OpCode.Name)"
    if ($op -match '^(brtrue|brfalse)(\.s)?$') { return @(1, 0) }
    if ($op -match '^(beq|bne\.un|bge|bgt|ble|blt)(\.un)?(\.s)?$') { return @(2, 0) }
    if ($op -match '^(add|sub|mul|div|rem|and|or|xor|shl|shr|ceq|cgt|clt)(\.un|\.ovf|\.ovf\.un)?$') { return @(2, 1) }
    if ($op -eq 'neg' -or $op -eq 'not') { return @(1, 1) }
    return $null
}

# What the walk needs to know about one method body, built once per method:
#   Instrs  the instructions;  Bar  indexes another instruction can jump to, and handler starts
#   Stores  local index -> indexes of its stores;  Addr  locals whose address is taken
function Get-TcpkIlMethodInfo {
    param($Ctx, $Method)
    # The token keeps apart names that differ only in case (a @{} key ignores case) and
    # generic-arity overloads (FullName leaves the arity out).
    $key = "$($Method.MetadataToken.ToInt32())|$($Method.FullName)"
    if ($Ctx.Methods.ContainsKey($key)) { return $Ctx.Methods[$key] }
    $instrs = @($Method.Body.Instructions)
    $pos = @{}
    for ($i = 0; $i -lt $instrs.Count; $i++) { $pos[$instrs[$i].Offset] = $i }
    $bar = New-Object 'System.Collections.Generic.HashSet[int]'
    $stores = @{}
    $addr = New-Object 'System.Collections.Generic.HashSet[int]'
    for ($i = 0; $i -lt $instrs.Count; $i++) {
        $ins = $instrs[$i]
        $op = "$($ins.OpCode.Name)"
        $to = $ins.Operand -as [Mono.Cecil.Cil.Instruction]
        if ($to -and $pos.ContainsKey($to.Offset)) { [void]$bar.Add($pos[$to.Offset]) }
        elseif ($ins.Operand -is [Mono.Cecil.Cil.Instruction[]]) { foreach ($x in $ins.Operand) { if ($x -and $pos.ContainsKey($x.Offset)) { [void]$bar.Add($pos[$x.Offset]) } } }
        if ($op -like 'stloc*') {
            $li = Get-TcpkIlLocalIndex $ins
            if ($li -ge 0) {
                if (-not $stores.ContainsKey($li)) { $stores[$li] = New-Object 'System.Collections.Generic.List[int]' }
                $stores[$li].Add($i)
            }
        } elseif ($op -like 'ldloca*') {
            $v = $ins.Operand -as [Mono.Cecil.Cil.VariableDefinition]
            if ($v) { [void]$addr.Add($v.Index) }
        }
    }
    foreach ($h in @($Method.Body.ExceptionHandlers)) {
        foreach ($x in @($h.TryStart, $h.HandlerStart, $h.FilterStart)) { if ($x -and $pos.ContainsKey($x.Offset)) { [void]$bar.Add($pos[$x.Offset]) } }
    }
    $info = [pscustomobject]@{ Method = $Method; Instrs = $instrs; Bar = $bar; Stores = $stores; Addr = $addr }
    $Ctx.Methods[$key] = $info
    return $info
}

# Index of the instruction that pushed the value $Depth places below the top of the stack just
# before instruction $Index runs, or -1 when that is not one place in straight-line code.
function Get-TcpkIlProducer {
    param($Info, [int]$Index, [int]$Depth)
    if ($Index -le 0 -or $Info.Bar.Contains($Index)) { return -1 }
    $need = $Depth
    $instrs = $Info.Instrs
    for ($j = $Index - 1; $j -ge 0 -and ($Index - $j) -le 256; $j--) {
        $e = Get-TcpkIlArgEffect $instrs[$j]
        if ($null -eq $e) { return -1 }
        if ($need -lt $e[1]) {
            if ("$($instrs[$j].OpCode.Name)" -eq 'dup') { return (Get-TcpkIlProducer -Info $Info -Index $j -Depth 0) }
            return $j
        }
        $need = $need - $e[1] + $e[0]
        if ($Info.Bar.Contains($j)) { return -1 }
    }
    return -1
}

# Field full name -> stores of that field anywhere in the module (an address taken counts twice, so
# such a field is never followed). Built on first use for one assembly.
function Get-TcpkIlFieldStores {
    param($Ctx)
    if ($null -ne $Ctx.Fields) { return $Ctx.Fields }
    $map = @{}
    foreach ($t in $Ctx.Types) {
        foreach ($m in $t.Methods) {
            if (-not $m.HasBody) { continue }
            $instrs = $m.Body.Instructions
            for ($i = 0; $i -lt $instrs.Count; $i++) {
                $op = "$($instrs[$i].OpCode.Name)"
                if ($op -ne 'stsfld' -and $op -ne 'stfld' -and $op -ne 'ldflda' -and $op -ne 'ldsflda') { continue }
                $f = $instrs[$i].Operand -as [Mono.Cecil.FieldReference]
                if (-not $f) { continue }
                $k = "$($f.FullName)"
                if (-not $map.ContainsKey($k)) { $map[$k] = New-Object 'System.Collections.Generic.List[object]' }
                $map[$k].Add([pscustomobject]@{ M = $m; I = $i })
                if ($op -like '*flda') { $map[$k].Add([pscustomobject]@{ M = $m; I = -1 }) }
            }
        }
    }
    $Ctx.Fields = $map
    return $map
}

# Shape of the value instruction $Index of a method pushes. See the top of this section.
function ConvertTo-TcpkIlShape {
    param($Ctx, $Info, [int]$Index, [int]$Depth = 0)
    if ($Index -lt 0) { return (New-TcpkIlShape 'dynamic' 'merge') }
    if ($Depth -gt 12 -or $Ctx.Budget -le 0) { return (New-TcpkIlShape 'dynamic' 'limit') }
    $Ctx.Budget--
    $ins = $Info.Instrs[$Index]
    $op = "$($ins.OpCode.Name)"
    $sub = { param([int]$At, [int]$Slot) ConvertTo-TcpkIlShape -Ctx $Ctx -Info $Info -Index (Get-TcpkIlProducer -Info $Info -Index $At -Depth $Slot) -Depth ($Depth + 1) }

    if ($op -eq 'ldstr') { return (New-TcpkIlShape 'literal' "$($ins.Operand)") }
    if ($op -eq 'ldnull') { return (New-TcpkIlShape 'null') }
    $i4 = Get-TcpkIlI4Value $ins
    if ($null -ne $i4) { return (New-TcpkIlShape 'int' "$i4") }
    if ($op -match '^ldarg(\.[0-3]|\.s)?$') {
        $n = -1
        if ($op -match '^ldarg\.([0-3])$') { $n = [int]$matches[1] }
        else { $pd = $ins.Operand -as [Mono.Cecil.ParameterDefinition]; if ($pd) { $n = $pd.Sequence } }
        if ($Info.Method.HasThis -and $n -eq 0) { return (New-TcpkIlShape 'this') }
        return (New-TcpkIlShape 'param' "$n")
    }
    if ($op -match '^ldloc(\.[0-3]|\.s)?$') {
        $li = Get-TcpkIlLocalIndex $ins
        if ($li -lt 0 -or $Info.Addr.Contains($li)) { return (New-TcpkIlShape 'dynamic' 'local-address') }
        $st = $Info.Stores[$li]
        if (-not $st -or $st.Count -ne 1) { return (New-TcpkIlShape 'dynamic' 'local-stores') }
        $seen = "$($Info.Method.FullName)|$($st[0])"
        if (-not $Ctx.Seen.Add($seen)) { return (New-TcpkIlShape 'dynamic' 'cycle') }
        try { return (& $sub $st[0] 0) } finally { [void]$Ctx.Seen.Remove($seen) }
    }
    if ($op -eq 'ldsfld' -or $op -eq 'ldfld') {
        $fd = $ins.Operand -as [Mono.Cecil.FieldDefinition]
        if (-not $fd) { return (New-TcpkIlShape 'dynamic' 'field') }
        $st = (Get-TcpkIlFieldStores -Ctx $Ctx)["$($fd.FullName)"]
        if (-not $st -or $st.Count -ne 1 -or $st[0].I -lt 0 -or -not $st[0].M.HasBody) { return (New-TcpkIlShape 'dynamic' 'field-stores') }
        $fi = Get-TcpkIlMethodInfo -Ctx $Ctx -Method $st[0].M
        $seen = "$($st[0].M.FullName)|$($st[0].I)"
        if (-not $Ctx.Seen.Add($seen)) { return (New-TcpkIlShape 'dynamic' 'cycle') }
        try { return (ConvertTo-TcpkIlShape -Ctx $Ctx -Info $fi -Index (Get-TcpkIlProducer -Info $fi -Index $st[0].I -Depth 0) -Depth ($Depth + 1)) }
        finally { [void]$Ctx.Seen.Remove($seen) }
    }
    if ($op -eq 'castclass' -or $op -eq 'isinst' -or $op -eq 'unbox.any') { return (& $sub $Index 0) }
    if ($op -like 'ldelem*') {
        $arr = & $sub $Index 1
        if ($arr.K -eq 'filelist') { return (New-TcpkIlShape 'element' '' @($arr)) }
        return (New-TcpkIlShape 'dynamic' 'array-element')
    }
    if ($op -ne 'call' -and $op -ne 'callvirt' -and $op -ne 'newobj') { return (New-TcpkIlShape 'dynamic' $op) }

    $r = $ins.Operand -as [Mono.Cecil.MethodReference]
    if (-not $r) { return (New-TcpkIlShape 'dynamic' $op) }
    $key = Get-TcpkIlMethodKey $r
    $n = $r.Parameters.Count
    $types = @(foreach ($p in $r.Parameters) { "$($p.ParameterType.FullName)" })
    $arg = { param([int]$P) & $sub $Index ($n - 1 - $P) }
    switch ($key) {
        'System.IO.Path::Combine' {
            if ($n -lt 2 -or @($types | Where-Object { $_ -ne 'System.String' }).Count) { return (New-TcpkIlShape 'dynamic' 'combine-array') }
            return (New-TcpkIlShape 'combine' '' @(for ($p = 0; $p -lt $n; $p++) { & $arg $p }))
        }
        'System.String::Concat' {
            if ($n -lt 2 -or $n -gt 4 -or @($types | Where-Object { $_ -ne 'System.String' -and $_ -ne 'System.Object' }).Count) { return (New-TcpkIlShape 'dynamic' 'concat-array') }
            return (New-TcpkIlShape 'concat' '' @(for ($p = 0; $p -lt $n; $p++) { & $arg $p }))
        }
        'System.IO.Path::GetFullPath'      { if ($n -eq 1) { return (& $arg 0) } }
        'System.IO.Path::GetDirectoryName' { if ($n -eq 1) { return (New-TcpkIlShape 'parent' '' @(& $arg 0)) } }
        'System.IO.Path::GetFileName'      { if ($n -eq 1) { return (New-TcpkIlShape 'leaf' '' @(& $arg 0)) } }
        'System.IO.Path::GetTempPath'      { return (New-TcpkIlShape 'temp') }
        'System.IO.Path::GetTempFileName'  { return (New-TcpkIlShape 'tempfile') }
        'System.IO.Path::GetRandomFileName' { return (New-TcpkIlShape 'random') }
        'System.Guid::NewGuid'             { return (New-TcpkIlShape 'random') }
        'System.Guid::ToString'            { return (New-TcpkIlShape 'random') }
        'System.Environment::GetFolderPath' {
            $a = & $arg 0
            if ($a.K -eq 'int') { return (New-TcpkIlShape 'folder' $a.V) }
        }
        'System.Environment::GetEnvironmentVariable' {
            if ($n -eq 1) { $a = & $arg 0; if ($a.K -eq 'literal') { return (New-TcpkIlShape 'env' $a.V) } }
        }
        'System.Environment::ExpandEnvironmentVariables' { if ($n -eq 1) { return (New-TcpkIlShape 'expand' '' @(& $arg 0)) } }
        'System.Environment::get_CurrentDirectory' { return (New-TcpkIlShape 'cwd') }
        'System.IO.Directory::GetCurrentDirectory' { return (New-TcpkIlShape 'cwd') }
        'System.AppDomain::get_BaseDirectory'      { return (New-TcpkIlShape 'appbase') }
        'System.AppContext::get_BaseDirectory'     { return (New-TcpkIlShape 'appbase') }
        'System.Windows.Forms.Application::get_StartupPath'    { return (New-TcpkIlShape 'appbase') }
        'System.Windows.Forms.Application::get_ExecutablePath' { return (New-TcpkIlShape 'appexe') }
        'System.Reflection.Assembly::get_Location' { return (Get-TcpkIlLocationShape -Info $Info -Index $Index) }
        'System.Configuration.ConfigurationManager::get_AppSettings'  { return (New-TcpkIlShape 'appsettings') }
        'System.Configuration.ConfigurationSettings::get_AppSettings' { return (New-TcpkIlShape 'appsettings') }
        'System.Collections.Specialized.NameValueCollection::get_Item' {
            if ($n -eq 1 -and $types[0] -eq 'System.String') {
                $owner = & $sub $Index 1
                $a = & $arg 0
                if ($owner.K -eq 'appsettings' -and $a.K -eq 'literal') { return (New-TcpkIlShape 'config' $a.V) }
            }
        }
        'System.IO.DirectoryInfo::.ctor' { if ($n -eq 1 -and $types[0] -eq 'System.String') { return (New-TcpkIlShape 'dirinfo' '' @(& $arg 0)) } }
        'System.Collections.Generic.IEnumerable`1::GetEnumerator' {
            $owner = & $sub $Index 0
            if ($owner.K -eq 'filelist') { return (New-TcpkIlShape 'enumerator' '' @($owner)) }
        }
        'System.Collections.Generic.IEnumerator`1::get_Current' {
            $owner = & $sub $Index 0
            if ($owner.K -eq 'enumerator') { return (New-TcpkIlShape 'element' '' @($owner.C[0])) }
        }
        'System.IO.FileSystemInfo::get_FullName' { $owner = & $sub $Index 0; if ($owner.K -eq 'element') { return $owner } }
        'System.IO.FileInfo::get_FullName'       { $owner = & $sub $Index 0; if ($owner.K -eq 'element') { return $owner } }
        'System.Linq.Enumerable::ToArray'        { $a = & $arg 0; if ($a.K -eq 'filelist') { return $a } }
        default {
            if ($script:TcpkIlListingApis.ContainsKey($key)) {
                $pat = New-TcpkIlShape 'literal' '*'
                $si = @(for ($p = 0; $p -lt $n; $p++) { if ($types[$p] -eq 'System.String') { $p } })
                if ($key -like 'System.IO.DirectoryInfo::*') {
                    $owner = & $sub $Index $n
                    if ($owner.K -ne 'dirinfo') { return (New-TcpkIlShape 'dynamic' 'directory-info') }
                    if ($si.Count -ge 1) { $pat = & $arg $si[0] }
                    return (New-TcpkIlShape 'filelist' $key @($owner.C[0], $pat))
                }
                if ($si.Count -lt 1 -or $si[0] -ne 0) { return (New-TcpkIlShape 'dynamic' 'listing') }
                if ($si.Count -ge 2) { $pat = & $arg $si[1] }
                return (New-TcpkIlShape 'filelist' $key @((& $arg 0), $pat))
            }
        }
    }
    return (New-TcpkIlShape 'dynamic' $key)
}

# Assembly.Location of whom: the entry assembly (the program), this assembly, or something else.
function Get-TcpkIlLocationShape {
    param($Info, [int]$Index)
    $p = Get-TcpkIlProducer -Info $Info -Index $Index -Depth 0
    if ($p -lt 0) { return (New-TcpkIlShape 'dynamic' 'location') }
    $pr = $Info.Instrs[$p].Operand -as [Mono.Cecil.MethodReference]
    if (-not $pr) { return (New-TcpkIlShape 'dynamic' 'location') }
    $pk = Get-TcpkIlMethodKey $pr
    if ($pk -eq 'System.Reflection.Assembly::GetEntryAssembly') { return (New-TcpkIlShape 'appexe') }
    if ($pk -eq 'System.Reflection.Assembly::GetExecutingAssembly') { return (New-TcpkIlShape 'asmfile') }
    if ($pk -eq 'System.Type::get_Assembly') {
        # typeof(T).Assembly: this assembly only when T is defined in it.
        $q = Get-TcpkIlProducer -Info $Info -Index $p -Depth 0
        if ($q -ge 0) {
            $qr = $Info.Instrs[$q].Operand -as [Mono.Cecil.MethodReference]
            if ($qr -and (Get-TcpkIlMethodKey $qr) -eq 'System.Type::GetTypeFromHandle') {
                $t = Get-TcpkIlProducer -Info $Info -Index $q -Depth 0
                if ($t -ge 0 -and "$($Info.Instrs[$t].OpCode.Name)" -eq 'ldtoken' -and $Info.Instrs[$t].Operand -is [Mono.Cecil.TypeDefinition]) { return (New-TcpkIlShape 'asmfile') }
            }
        }
    }
    return (New-TcpkIlShape 'dynamic' 'location')
}

# Text of a shape: a path with {placeholders} for the parts that depend on the host or the run.
function Format-TcpkIlShape {
    param($Shape)
    if ($null -eq $Shape) { return '{?}' }
    $kids = @(foreach ($c in @($Shape.C)) { Format-TcpkIlShape $c })
    switch ("$($Shape.K)") {
        'literal'    { return "$($Shape.V)" }
        'combine'    { return ($kids -join '\') }
        'concat'     { return ($kids -join '') }
        'expand'     { return "{expand:$($kids -join '')}" }
        'parent'     { return "{directory-of:$($kids -join '')}" }
        'leaf'       { return "{name-of:$($kids -join '')}" }
        'dirinfo'    { return ($kids -join '') }
        'filelist'   { return "{files:$($kids[0])|$($kids[1])}" }
        'enumerator' { return ($kids -join '') }
        'element'    { return "{each:$($kids -join '')}" }
        'folder' {
            $nm = "$($Shape.V)"
            try { $nm = "$([Enum]::ToObject([System.Environment+SpecialFolder], [int]$Shape.V))" } catch { $nm = "$($Shape.V)" }
            return "{folder:$nm}"
        }
        default { if ("$($Shape.V)") { return "{$($Shape.K):$($Shape.V)}" } return "{$($Shape.K)}" }
    }
}

# Index of the $Nth System.String parameter of a call target, -1 when there is none.
function Get-TcpkIlStringParam {
    param($Ref, [int]$Nth = 0)
    $seen = 0
    for ($p = 0; $p -lt $Ref.Parameters.Count; $p++) {
        if ("$($Ref.Parameters[$p].ParameterType.FullName)" -ne 'System.String') { continue }
        if ($seen -eq $Nth) { return $p }
        $seen++
    }
    return -1
}

# Calls in one method, and in the methods of this module it calls, that check a file before it is
# loaded (signature, strong name, public key token). '' when there are none.
function Get-TcpkIlVerifyCall {
    param($Method, [int]$MaxCallees = 20)
    $todo = New-Object 'System.Collections.Generic.List[object]'
    $todo.Add($Method)
    $done = 0
    for ($k = 0; $k -lt $todo.Count -and $k -le $MaxCallees; $k++) {
        $m = $todo[$k]
        if (-not $m.HasBody) { continue }
        foreach ($ins in $m.Body.Instructions) {
            $op = "$($ins.OpCode.Name)"
            if ($op -ne 'call' -and $op -ne 'callvirt' -and $op -ne 'newobj') { continue }
            $r = $ins.Operand -as [Mono.Cecil.MethodReference]
            if (-not $r) { continue }
            $key = Get-TcpkIlMethodKey $r
            $md = $r -as [Mono.Cecil.MethodDefinition]
            if ($md -and $md.IsPInvokeImpl -and $md.PInvokeInfo) {
                $ep = "$($md.PInvokeInfo.EntryPoint)"; if (-not $ep) { $ep = "$($md.Name)" }
                $key = "pinvoke::$ep"
            }
            if ($key -match $script:TcpkIlVerifyRx) { return ($key -split '::')[-1] }
            if ($k -eq 0 -and $md -and $md.HasBody -and $todo.Count -le $MaxCallees -and -not $todo.Contains($md)) { $todo.Add($md) }
        }
    }
    return ''
}

# Every call in a managed assembly that loads code from a path, or writes a file, with the shape of
# that path. Reads the file and disposes it again; the result holds plain values only.
# Returns [pscustomobject]@{ Ok; Managed; Error; Name; EntryPoint; Framework; Refs; Sites; Costura;
#   UsesTemp; Capped }.
#   Managed  $false: not a .NET assembly (nothing to read, not an error)
#   Ok       $false with Managed: the metadata or IL could not be read; Error says why
#   Sites    @({ Kind; Api; Key; Type; Method; Token; Shape; Text; Pattern; Via; Verify })
#            Kind  file     a load of the file the path names
#                  native   the same for a native DLL
#                  dir      a load of the files of a directory: Via 'element' (a listed file is loaded,
#                           followed through the IL), 'catalog' (DirectoryCatalog), 'cooccur' (a
#                           listing and a load in one method that the IL does not connect)
#                  native-dir  a directory added to the DLL search (SetDllDirectory, AddDllDirectory)
#                  handler  a resolver is registered; no path
#                  bytes    Assembly.Load / AppDomain.Load: bytes or an assembly name, no path
#                  write    a file is written (only when the assembly uses the temp directory)
#   Costura  '32\<name>' or '64\<name>' for each native DLL a Costura build carries as a costura32.* or
#            costura64.* resource
function Get-TcpkManagedLoadSites {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$DllPath, [int]$MaxSites = 200)
    $res = [pscustomobject]@{ Ok = $false; Managed = $false; Error = ''; Name = ''; EntryPoint = $false; Framework = ''; Refs = @(); Sites = @(); Costura = @(); UsesTemp = $false; Capped = $false }
    if (-not (Initialize-TcpkCecil)) { $res.Error = 'Mono.Cecil is not available'; return $res }
    if (-not (Test-Path -LiteralPath $DllPath -PathType Leaf)) { $res.Error = 'file not found'; return $res }
    $asm = $null
    try { $asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($DllPath) }
    catch [System.BadImageFormatException] { return $res }
    catch { $res.Managed = $true; $res.Error = "metadata not read: $($_.Exception.GetBaseException().Message)"; return $res }
    $res.Managed = $true
    try {
        $mod = $asm.MainModule
        $res.Name = "$($asm.Name.Name)"
        $res.EntryPoint = ($null -ne $mod.EntryPoint)
        $res.Refs = @(foreach ($a in $mod.AssemblyReferences) { "$($a.Name)" })
        foreach ($ca in $asm.CustomAttributes) {
            if ("$($ca.AttributeType.FullName)" -eq 'System.Runtime.Versioning.TargetFrameworkAttribute' -and $ca.ConstructorArguments.Count) { $res.Framework = "$($ca.ConstructorArguments[0].Value)" }
        }
        $res.Costura = @(foreach ($rs in $mod.Resources) {
            $m = [regex]::Match("$($rs.Name)", '^costura(?<b>32|64)\.(?<n>.+?\.dll)(?:\.compressed)?$', 'IgnoreCase')
            if ($m.Success) { "$($m.Groups['b'].Value)\$($m.Groups['n'].Value.ToLowerInvariant())" }
        })
        $refKeys = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
        foreach ($mr in $mod.GetMemberReferences()) { if ($mr -is [Mono.Cecil.MethodReference]) { [void]$refKeys.Add((Get-TcpkIlMethodKey $mr)) } }
        $res.UsesTemp = $refKeys.Contains('System.IO.Path::GetTempPath') -or $refKeys.Contains('System.IO.Path::GetTempFileName')
        $types = @($mod.GetTypes())
        $pinv = @{}
        foreach ($t in $types) {
            foreach ($m in $t.Methods) {
                if (-not $m.IsPInvokeImpl -or -not $m.PInvokeInfo) { continue }
                $ep = "$($m.PInvokeInfo.EntryPoint)"; if (-not $ep) { $ep = "$($m.Name)" }
                if ($ep -match $script:TcpkIlPinvokeLoadRx) { $pinv["$($m.FullName)"] = $ep }
            }
        }
        $wantLoad = $pinv.Count -gt 0
        if (-not $wantLoad) { foreach ($k in $script:TcpkIlLoadSinkMap.Keys) { if ($refKeys.Contains($k)) { $wantLoad = $true; break } } }
        if (-not $wantLoad) { $res.Ok = $true; return $res }

        $ctx = @{ Types = $types; Methods = @{}; Fields = $null; Budget = 0; Seen = (New-Object 'System.Collections.Generic.HashSet[string]') }
        $sites = New-Object 'System.Collections.Generic.List[object]'
        $lists = @{}     # method full name -> indexes of listing calls
        $ftn = @{}       # method full name -> full names of methods it takes the address of
        $byName = @{}    # method full name -> method
        foreach ($t in $types) {
            if (Test-TcpkCheckBudgetExpired) { $res.Capped = $true; Write-Verbose "Get-TcpkManagedLoadSites: budget reached in $DllPath"; break }
            foreach ($m in $t.Methods) {
                if (-not $m.HasBody) { continue }
                $instrs = $m.Body.Instructions
                $info = $null
                for ($i = 0; $i -lt $instrs.Count; $i++) {
                    $ins = $instrs[$i]
                    $opn = $ins.OpCode.Name
                    if ($opn -ne 'call' -and $opn -ne 'callvirt' -and $opn -ne 'newobj' -and $opn -ne 'ldftn') { continue }
                    $r = $ins.Operand -as [Mono.Cecil.MethodReference]
                    if (-not $r) { continue }
                    $mk = "$($m.FullName)"
                    if ($opn -eq 'ldftn') {
                        if (-not $ftn.ContainsKey($mk)) { $ftn[$mk] = New-Object 'System.Collections.Generic.List[string]' }
                        $ftn[$mk].Add("$($r.FullName)")
                        $ftn[$mk].Add((Get-TcpkIlMethodKey $r))
                        continue
                    }
                    $kind = ''; $key = ''; $api = ''
                    if ($pinv.Count -and $pinv.ContainsKey("$($r.FullName)")) {
                        $key = "pinvoke::$($pinv["$($r.FullName)"])"; $api = $pinv["$($r.FullName)"]
                        $kind = 'native'; if ($api -like '*Directory*') { $kind = 'native-dir' }
                    } elseif ($script:TcpkIlLoadScanNames.Contains("$($r.Name)")) {
                        if ("$($r.Name)" -eq '.ctor' -and @('DirectoryCatalog', 'FileStream', 'DirectoryInfo') -notcontains "$($r.DeclaringType.Name)") { continue }
                        $key = Get-TcpkIlMethodKey $r
                        if ($script:TcpkIlListingApis.ContainsKey($key)) {
                            if (-not $lists.ContainsKey($mk)) { $lists[$mk] = New-Object 'System.Collections.Generic.List[int]' }
                            $lists[$mk].Add($i); $byName[$mk] = $m
                            continue
                        }
                        if ($script:TcpkIlLoadSinkMap.ContainsKey($key)) { $kind = $script:TcpkIlLoadSinkMap[$key] }
                        elseif ($res.UsesTemp -and $script:TcpkIlWriteSinkMap.ContainsKey($key)) { $kind = 'write' }
                        $api = ($key -replace '^.*\.([^.]+::)', '$1') -replace '::\.ctor$', '' -replace '::', '.'
                    }
                    if (-not $kind) { continue }
                    if ($sites.Count -ge $MaxSites) { $res.Capped = $true; continue }
                    $byName[$mk] = $m
                    $site = [pscustomobject]@{ Kind = $kind; Api = $api; Key = $key; Type = "$($t.FullName)"; Method = "$($m.Name)"; MethodKey = $mk
                        Token = ('0x{0:X8}' -f $m.MetadataToken.ToInt32()); Shape = $null; Text = ''; Pattern = ''; Via = 'direct'; Verify = '' }
                    if ($kind -ne 'handler' -and $kind -ne 'bytes') {
                        $nth = 0; if ($kind -eq 'write') { $nth = $script:TcpkIlWriteSinkMap[$key] }
                        $p = Get-TcpkIlStringParam -Ref $r -Nth $nth
                        if ($p -lt 0) { continue }
                        if (-not $info) { $info = Get-TcpkIlMethodInfo -Ctx $ctx -Method $m }
                        $n = $r.Parameters.Count
                        if ($key -eq 'System.IO.FileStream::.ctor') {
                            # Only a mode that creates or truncates writes the file: CreateNew 1, Create 2,
                            # OpenOrCreate 4, Truncate 5, Append 6.
                            if ($n -lt 2 -or "$($r.Parameters[1].ParameterType.FullName)" -ne 'System.IO.FileMode') { continue }
                            $mi = Get-TcpkIlProducer -Info $info -Index $i -Depth ($n - 2)
                            $mv = $null; if ($mi -ge 0) { $mv = Get-TcpkIlI4Value $info.Instrs[$mi] }
                            if (@(1, 2, 4, 5, 6) -notcontains $mv) { continue }
                        }
                        $ctx.Budget = 400
                        $site.Shape = ConvertTo-TcpkIlShape -Ctx $ctx -Info $info -Index (Get-TcpkIlProducer -Info $info -Index $i -Depth ($n - 1 - $p))
                        if ($kind -eq 'dir') {
                            $site.Via = 'catalog'
                            $site.Pattern = '*.dll'
                            $pp = Get-TcpkIlStringParam -Ref $r -Nth 1
                            if ($pp -ge 0) {
                                $ps = ConvertTo-TcpkIlShape -Ctx $ctx -Info $info -Index (Get-TcpkIlProducer -Info $info -Index $i -Depth ($n - 1 - $pp))
                                $site.Pattern = Format-TcpkIlShape $ps
                            }
                        } elseif (($kind -eq 'file' -or $kind -eq 'native') -and $site.Shape.K -eq 'element') {
                            # A file of a listing: the load reads every file of that directory.
                            $site.Kind = 'dir'; $site.Via = 'element'
                            $site.Pattern = Format-TcpkIlShape $site.Shape.C[0].C[1]
                            $site.Shape = $site.Shape.C[0].C[0]
                        }
                        $site.Text = Format-TcpkIlShape $site.Shape
                    }
                    $sites.Add($site)
                }
            }
        }

        # A listing and a load in one method that the IL does not connect, or a listing beside a
        # delegate to a load (a method group, or a lambda that loads its parameter). A lead only.
        $paramLoads = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($s in $sites) { if (($s.Kind -eq 'file' -or $s.Kind -eq 'native') -and $s.Shape -and $s.Shape.K -eq 'param') { [void]$paramLoads.Add($s.MethodKey) } }
        foreach ($mk in @($lists.Keys)) {
            $loose = @($sites | Where-Object { $_.MethodKey -eq $mk -and ($_.Kind -eq 'file' -or $_.Kind -eq 'native') -and $_.Shape -and @('dynamic', 'param', 'merge') -contains $_.Shape.K })
            $viaFtn = $false
            if ($ftn.ContainsKey($mk)) { foreach ($x in $ftn[$mk]) { if ($script:TcpkIlLoadSinkMap.ContainsKey($x) -or $paramLoads.Contains($x)) { $viaFtn = $true; break } } }
            if (-not $loose.Count -and -not $viaFtn) { continue }
            $m = $byName[$mk]
            $info = Get-TcpkIlMethodInfo -Ctx $ctx -Method $m
            foreach ($i in $lists[$mk]) {
                if ($sites.Count -ge $MaxSites) { $res.Capped = $true; break }
                $ctx.Budget = 400
                $ls = ConvertTo-TcpkIlShape -Ctx $ctx -Info $info -Index $i
                if ($ls.K -ne 'filelist') { continue }
                # A listing that cannot return a DLL or a program ('*.log', '*.xml') says nothing
                # about a load call beside it. A pattern the IL does not give ({...}) is kept.
                $pt = Format-TcpkIlShape $ls.C[1]
                if (-not $pt.Contains('{') -and -not ($pt.EndsWith('*') -or $pt -like '*.dll' -or $pt -like '*.exe')) {
                    Write-Verbose "Get-TcpkManagedLoadSites: listing '$pt' in $mk left out: it cannot return a DLL"
                    continue
                }
                $sites.Add([pscustomobject]@{ Kind = 'dir'; Api = ((Get-TcpkIlMethodKey $info.Instrs[$i].Operand) -replace '^.*\.([^.]+::)', '$1' -replace '::', '.'); Key = ''
                    Type = "$($m.DeclaringType.FullName)"; Method = "$($m.Name)"; MethodKey = $mk; Token = ('0x{0:X8}' -f $m.MetadataToken.ToInt32())
                    Shape = $ls.C[0]; Text = (Format-TcpkIlShape $ls.C[0]); Pattern = (Format-TcpkIlShape $ls.C[1]); Via = 'cooccur'; Verify = '' })
            }
        }

        # A check of the file before the load, in the loading method or one it calls.
        $verify = @{}
        foreach ($s in $sites) {
            if ($s.Kind -eq 'handler' -or $s.Kind -eq 'write' -or $s.Kind -eq 'bytes') { continue }
            if (-not $verify.ContainsKey($s.MethodKey)) { $verify[$s.MethodKey] = Get-TcpkIlVerifyCall -Method $byName[$s.MethodKey] }
            $s.Verify = $verify[$s.MethodKey]
        }
        $res.Sites = $sites.ToArray()
        $res.Ok = $true
        return $res
    } catch {
        $res.Error = "IL not read: $($_.Exception.GetBaseException().Message)"
        return $res
    } finally {
        if ($asm) { $asm.Dispose() }
    }
}
