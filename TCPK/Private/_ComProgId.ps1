#requires -Version 5.1
# COM classes the target asks for by name (ProgID), for Test-TcpkComRedirection.
#
#   Get-TcpkProgIdActivations  literal ProgIDs the target's code activates
#   Resolve-TcpkProgId         ProgID -> CLSID as HKLM has it
#
# Only call sites count: Type.GetTypeFromProgID and VB CreateObject in IL, CreateObject and
# ActiveXObject in shipped .vbs, .wsf and .hta files. A ProgID-shaped string elsewhere in a binary
# is not an activation.

# Bitness of the process a managed module runs in: '64', '32', or 'any' for an AnyCPU DLL, which
# takes the bitness of its host.
function Get-TcpkManagedBitness {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Module)
    $arch = "$($Module.Architecture)"
    if ($arch -eq 'AMD64' -or $arch -eq 'ARM64' -or $arch -eq 'IA64') { return '64' }
    if (([int]$Module.Attributes -band [int][Mono.Cecil.ModuleAttributes]::Required32Bit) -ne 0) { return '32' }
    if (-not (Test-TcpkDllResolveOs64)) { return '32' }
    if ("$($Module.Kind)" -eq 'Dll') { return 'any' }
    return '64'
}

# The ProgID a call passes, '' when it is not a plain literal. The arguments are pushed in order,
# so with n parameters the first is the n-th instruction before the call, as long as each of them
# is pushed by one instruction. A server name that is not empty activates on another machine:
# that class is registered there, not here.
function Get-TcpkProgIdArgument {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Call, [int]$ParameterCount)
    $first = $null
    $cur = $Call
    for ($i = 1; $i -le $ParameterCount; $i++) {
        do { $cur = $cur.Previous } while ($cur -and "$($cur.OpCode.Name)" -eq 'nop')
        if (-not $cur) { return '' }
        $op = "$($cur.OpCode.Name)"
        if ($op -ne 'ldstr' -and $op -ne 'ldnull' -and $op -notlike 'ldc.i4*') { return '' }
        if ($op -eq 'ldstr' -and $i -lt $ParameterCount -and "$($cur.Operand)") { return '' }
        $first = $cur
    }
    if (-not $first -or "$($first.OpCode.Name)" -ne 'ldstr') { return '' }
    return "$($first.Operand)".Trim()
}

# Literal ProgIDs the target activates.
# Writes [pscustomobject]@{ ProgId; File; Site; Bitness = '64'|'32'|'any'; Source }, one per ProgID
# and file. Source:
#   il         .NET code that creates the object: VB CreateObject, or GetTypeFromProgID in a method
#              that also calls Activator.CreateInstance
#   il-lookup  GetTypeFromProgID alone. Code also does that only to see whether a product is there.
#   script     a call in a script file
function Get-TcpkProgIdActivations {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    # A backslash would turn the name into a key path. ProgIDs have at most 39 characters.
    $nameRx = '^[A-Za-z][A-Za-z0-9_. -]{0,38}$'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        if (Test-TcpkIsFrameworkFile $pe.Name) { continue }
        $asm = Get-TcpkCecilAssembly -DllPath $pe.FullName
        if (-not $asm) { continue }
        $found = [ordered]@{}
        try {
            $mod = $asm.MainModule
            # Most assemblies have no such reference, so their method bodies are not read.
            if (-not @($mod.GetMemberReferences() | Where-Object { $_.Name -eq 'GetTypeFromProgID' -or $_.Name -eq 'CreateObject' }).Count) { continue }
            $bits = Get-TcpkManagedBitness -Module $mod
            foreach ($t in $mod.GetTypes()) {
                foreach ($m in $t.Methods) {
                    if (-not $m.HasBody) { continue }
                    $creates = $false
                    $asked = New-Object 'System.Collections.Generic.List[object]'
                    foreach ($ins in $m.Body.Instructions) {
                        if ("$($ins.OpCode.Name)" -notlike 'call*') { continue }
                        $ref = $ins.Operand -as [Mono.Cecil.MethodReference]
                        if (-not $ref) { continue }
                        $api = "$($ref.DeclaringType.FullName)::$($ref.Name)"
                        if ($api -eq 'System.Activator::CreateInstance') { $creates = $true; continue }
                        if ($api -ne 'System.Type::GetTypeFromProgID' -and $api -ne 'Microsoft.VisualBasic.Interaction::CreateObject') { continue }
                        $id = Get-TcpkProgIdArgument -Call $ins -ParameterCount $ref.Parameters.Count
                        if ($id -match $nameRx) { $asked.Add([pscustomobject]@{ ProgId = $id; Vb = ($ref.Name -eq 'CreateObject') }) }
                    }
                    foreach ($x in $asked) {
                        $src = 'il-lookup'
                        if ($creates -or $x.Vb) { $src = 'il' }
                        # The first place that creates the object, or else the first lookup.
                        if ($found.Contains($x.ProgId) -and ($src -ne 'il' -or $found[$x.ProgId].Source -eq 'il')) { continue }
                        $found[$x.ProgId] = [pscustomobject]@{ ProgId = $x.ProgId; File = "$($pe.FullName)"; Site = "$($t.FullName)::$($m.Name)"; Bitness = $bits; Source = $src }
                    }
                }
            }
        } catch {
            Write-Verbose "Get-TcpkProgIdActivations: $($pe.FullName) not read to the end: $($_.Exception.Message)"
        }
        foreach ($x in @($found.Values)) { $x }
    }

    $callRx = '(?i)\b(?:CreateObject|ActiveXObject)\s*\(?\s*(["''])([^"''\r\n]{1,60})\1'
    foreach ($f in Get-TcpkChildItemSafe -Path $Path -File) {
        if (Test-TcpkCheckBudgetExpired) { Write-Verbose 'Get-TcpkProgIdActivations: time budget used up in the script files'; break }
        if (@('.vbs', '.wsf', '.hta') -notcontains "$($f.Extension)") { continue }
        foreach ($m in [regex]::Matches("$(Read-TcpkAllText -Path $f.FullName)", $callRx)) {
            $id = $m.Groups[2].Value.Trim()
            if ($id -notmatch $nameRx -or -not $seen.Add("$($f.FullName)|$id")) { continue }
            [pscustomobject]@{ ProgId = $id; File = "$($f.FullName)"; Site = "$($f.Name)"; Bitness = 'any'; Source = 'script' }
        }
    }
}

# ProgID -> CLSID in HKLM.
# Loader facts: CLSIDFromProgID reads <ProgID>\CLSID (documented). CurVer names the current
# version of a version-independent ProgID (documented), but when the lookup falls back to it is
# not, so it is followed only when there is no CLSID subkey and Via says 'curver'.
# Returns [pscustomobject]@{ State; Clsid; Via = 'clsid'|'curver'; CurVer; Key; Error }. State:
#   resolved        Clsid is set
#   not-registered  HKLM has no such ProgID: nothing can be said about it from here
#   curver-broken   no CLSID subkey, and CurVer names a ProgID that is not registered or has none
#   no-class        the key exists and leads to no class by either way
#   unread          a key was refused
function Resolve-TcpkProgId {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ProgId, [string]$View = '64')
    $res = [pscustomobject]@{ State = 'not-registered'; Clsid = ''; Via = 'clsid'; CurVer = ''; Key = "$script:TcpkComClassesKey\$ProgId"; Error = '' }
    $clsidOf = {
        param([string]$Key)
        $v = Get-TcpkRegValueRaw -Key "$Key\CLSID" -Name '' -View $View
        if (-not $v.Ok) { $res.State = 'unread'; $res.Error = "$($v.Key) ($($v.Error))"; return }
        $x = "$($v.Value)".Trim()
        if ($x -match $script:TcpkComGuidRx) { $x }
    }
    $top = Read-TcpkRegKeyRaw -Key $res.Key -View $View -IncludeSubKeyNames
    if (-not $top.Ok) { $res.State = 'unread'; $res.Error = "$($res.Key) ($($top.Error))"; return $res }
    if (-not $top.Exists) { return $res }
    $res.State = 'no-class'
    if (@($top.SubKeyNames) -contains 'CLSID') {
        $res.Clsid = "$(& $clsidOf $res.Key)"
        if ($res.Clsid) { $res.State = 'resolved' }
        return $res
    }
    if (@($top.SubKeyNames) -notcontains 'CurVer') { return $res }
    $res.Via = 'curver'
    $cv = Get-TcpkRegValueRaw -Key "$($res.Key)\CurVer" -Name '' -View $View
    if (-not $cv.Ok) { $res.State = 'unread'; $res.Error = "$($cv.Key) ($($cv.Error))"; return $res }
    $res.CurVer = "$($cv.Value)".Trim()
    if (-not $res.CurVer -or $res.CurVer.Contains('\')) { return $res }
    $res.State = 'curver-broken'
    $res.Clsid = "$(& $clsidOf "$script:TcpkComClassesKey\$($res.CurVer)")"
    if ($res.Clsid) { $res.State = 'resolved' }
    return $res
}
