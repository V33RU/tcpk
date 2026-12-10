#requires -Version 5.1
# Fixtures for the checks of native libraries in managed code (DllPlantPInvoke and ManagedNativeLoad).
# The target is a real tree in the temp folder. Its assemblies are written with the Mono.Cecil that the
# module ships, so the module reads real metadata and IL. Nothing of it is ever loaded or started.
# Stand-ins: the DACL of each path (as ACE records, so the module's own evaluator judges them), the
# services, tasks and commands, the machine PATH, the KnownDLL list and the system directory.
# Dot-source after Import-Module.

InModuleScope TCPK { if (-not (Initialize-TcpkCecil)) { throw 'Mono.Cecil did not load' } }

$script:MfSep = [string][IO.Path]::DirectorySeparatorChar
$script:MfRoot = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-managed-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $script:MfRoot -Force | Out-Null

function Remove-ManagedFixture {
    InModuleScope TCPK { Clear-TcpkDllResolveCache -IncludeHostConstant; Clear-TcpkLoaderContextCache -IncludeHost; $script:TcpkJavaHostCommandCache = $null }
    if ($script:MfRoot -and [IO.Directory]::Exists($script:MfRoot)) { try { [IO.Directory]::Delete($script:MfRoot, $true) } catch { } }
}

# A PE without a CLI header: an apphost, or a native DLL.
function New-NativeFile([string]$Path, [switch]$X86) {
    $b = New-Object byte[] 1024
    $w = { param([int]$At, [byte[]]$V) [Array]::Copy($V, 0, $b, $At, $V.Length) }
    & $w 0 ([BitConverter]::GetBytes([uint16]0x5A4D)); & $w 0x3C ([BitConverter]::GetBytes([uint32]0x80)); & $w 0x80 ([BitConverter]::GetBytes([uint32]0x4550))
    $machine = 0x8664; $magic = 0x20B; $size = 0xF0
    if ($X86) { $machine = 0x14C; $magic = 0x10B; $size = 0xE0 }
    & $w 0x84 ([BitConverter]::GetBytes([uint16]$machine)); & $w 0x94 ([BitConverter]::GetBytes([uint16]$size)); & $w 0x98 ([BitConverter]::GetBytes([uint16]$magic))
    & $w (0x98 + 68) ([BitConverter]::GetBytes([uint16]3))
    [IO.File]::WriteAllBytes($Path, $b)
}

# A managed assembly.
#   -Refs      names of referenced assemblies
#   -PInvoke   @{ Module; Entry; Sp; Called } (Called $false: declared, and no code uses it)
#   -Calls     @{ Api; Name; Flags; Sp; Shape; Module (LoadLibrary of another DLL) }
#              Api    LoadLibrary, LoadLibraryEx, Load, TryLoad, LoadFor (with an assembly), FromPath,
#                     Resolver, Resolving
#              Flags  LoadLibraryEx; Sp  LoadFor (absent: null). 'field': read from a field
#              Shape  literal (default), field (the name comes from a field), branch and branch-to-call
#                     (one of two names), after-branch (an else block)
#   -Bits      '' AnyCPU, '32' needs 32 bit, '64'
#   -AsmSp     DefaultDllImportSearchPaths of the assembly
#   -Strings   string literals in the code
#   -Methods   name -> number of arguments, methods of a class UnsafeNativeMethods that do nothing
function New-ManagedFile {
    param([string]$Path, [string[]]$Refs = @(), [hashtable[]]$PInvoke = @(), [hashtable[]]$Calls = @(), [string]$Bits = '', $AsmSp = $null, [string[]]$Strings = @(), [hashtable]$Methods = @{}, [switch]$OverrideLoad)
    $name = [IO.Path]::GetFileNameWithoutExtension($Path)
    $kind = [Mono.Cecil.ModuleKind]::Dll
    if ($Path -like '*.exe') { $kind = [Mono.Cecil.ModuleKind]::Console }
    $ver = New-Object Version 1, 0, 0, 0
    $asm = [Mono.Cecil.AssemblyDefinition]::CreateAssembly((New-Object Mono.Cecil.AssemblyNameDefinition $name, $ver), $name, $kind)
    try {
        $mod = $asm.MainModule
        $ts = $mod.TypeSystem
        if ($Bits -eq '32') { $mod.Architecture = [Mono.Cecil.TargetArchitecture]::I386; $mod.Attributes = [Mono.Cecil.ModuleAttributes]'ILOnly, Required32Bit' }
        if ($Bits -eq '64') { $mod.Architecture = [Mono.Cecil.TargetArchitecture]::AMD64 }
        foreach ($r in $Refs) { $mod.AssemblyReferences.Add((New-Object Mono.Cecil.AssemblyNameReference $r, $ver)) }
        $type = New-Object Mono.Cecil.TypeDefinition 'Acme', 'Native', ([Mono.Cecil.TypeAttributes]'Public, Class'), $ts.Object
        $mod.Types.Add($type)
        $void = $ts.Void; $str = $ts.String; $ptr = $ts.IntPtr
        $static = [Mono.Cecil.MethodAttributes]'Public, Static'
        $spRef = New-Object Mono.Cecil.TypeReference 'System.Runtime.InteropServices', 'DllImportSearchPath', $mod, $ts.CoreLibrary, $true
        $attr = {
            param([int]$Value)
            $t = New-Object Mono.Cecil.TypeReference 'System.Runtime.InteropServices', 'DefaultDllImportSearchPathsAttribute', $mod, $ts.CoreLibrary
            $c = New-Object Mono.Cecil.MethodReference '.ctor', $void, $t
            $c.HasThis = $true
            $c.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition $spRef))
            # As bytes: prolog, the value, no named arguments.
            New-Object Mono.Cecil.CustomAttribute $c, ([byte[]](@(1, 0) + [BitConverter]::GetBytes($Value) + @(0, 0)))
        }
        if ($null -ne $AsmSp) { $asm.CustomAttributes.Add((& $attr $AsmSp)) }
        $declare = {
            param([string]$Module, [string]$Entry, $Ret, [object[]]$Params)
            $have = @($type.Methods | Where-Object { $_.Name -eq $Entry -and $_.PInvokeInfo -and $_.PInvokeInfo.Module.Name -eq $Module })
            if ($have.Count) { return $have[0] }
            $mr = @($mod.ModuleReferences | Where-Object { $_.Name -eq $Module })[0]
            if (-not $mr) { $mr = New-Object Mono.Cecil.ModuleReference $Module; $mod.ModuleReferences.Add($mr) }
            $m = New-Object Mono.Cecil.MethodDefinition $Entry, ([Mono.Cecil.MethodAttributes]'Public, Static, PInvokeImpl'), $Ret
            foreach ($x in $Params) { $m.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition $x)) }
            $m.PInvokeInfo = New-Object Mono.Cecil.PInvokeInfo ([Mono.Cecil.PInvokeAttributes]'CharSetUnicode, CallConvWinapi'), $Entry, $mr
            $type.Methods.Add($m)
            return $m
        }
        $op = [Mono.Cecil.Cil.OpCodes]
        if ($Methods.Count) {
            $ut = New-Object Mono.Cecil.TypeDefinition 'Acme', 'UnsafeNativeMethods', ([Mono.Cecil.TypeAttributes]'Class'), $ts.Object
            $mod.Types.Add($ut)
            foreach ($k in $Methods.Keys) {
                $um = New-Object Mono.Cecil.MethodDefinition $k, $static, $void
                for ($n = 0; $n -lt $Methods[$k]; $n++) { $um.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition $ts.Boolean)) }
                $ui = $um.Body.GetILProcessor()
                $ui.Append($ui.Create($op::Ret))
                $ut.Methods.Add($um)
            }
        }
        $body = New-Object Mono.Cecil.MethodDefinition 'Run', $static, $void
        $type.Methods.Add($body)
        $il = $body.Body.GetILProcessor()
        $fieldS = New-Object Mono.Cecil.FieldDefinition 'name', ([Mono.Cecil.FieldAttributes]'Public, Static'), $str
        $fieldI = New-Object Mono.Cecil.FieldDefinition 'flags', ([Mono.Cecil.FieldAttributes]'Public, Static'), $ts.Int32
        $type.Fields.Add($fieldS); $type.Fields.Add($fieldI)
        foreach ($s in $Strings) { $il.Append($il.Create($op::Ldstr, $s)); $il.Append($il.Create($op::Pop)) }
        foreach ($d in $PInvoke) {
            $entry = 'Fn'
            if ($d.ContainsKey('Entry')) { $entry = $d.Entry }
            $m = & $declare $d.Module $entry $void @()
            if ($d.ContainsKey('Sp')) { $m.CustomAttributes.Add((& $attr $d.Sp)) }
            if (-not $d.ContainsKey('Called') -or $d.Called) { $il.Append($il.Create($op::Call, $m)) }
        }
        $nat = New-Object Mono.Cecil.TypeReference 'System.Runtime.InteropServices', 'NativeLibrary', $mod, $ts.CoreLibrary
        $alc = New-Object Mono.Cecil.TypeReference 'System.Runtime.Loader', 'AssemblyLoadContext', $mod, $ts.CoreLibrary
        $asmT = New-Object Mono.Cecil.TypeReference 'System.Reflection', 'Assembly', $mod, $ts.CoreLibrary
        $nullT = New-Object Mono.Cecil.GenericInstanceType (New-Object Mono.Cecil.TypeReference 'System', 'Nullable`1', $mod, $ts.CoreLibrary, $true)
        $nullT.GenericArguments.Add($spRef)
        $method = {
            param($Owner, [string]$Name, $Ret, [object[]]$Params, [switch]$This)
            $r = New-Object Mono.Cecil.MethodReference $Name, $Ret, $Owner
            $r.HasThis = [bool]$This
            foreach ($x in $Params) { $r.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition $x)) }
            return $r
        }
        foreach ($c in $Calls) {
            $shape = 'literal'
            if ($c.ContainsKey('Shape')) { $shape = $c.Shape }
            $end = $null
            if ($c.Api -eq 'FromPath') { $il.Append($il.Create($op::Ldnull)) }                       # 'this'
            $pushName = {
                if ($shape -eq 'field') { $il.Append($il.Create($op::Ldsfld, $fieldS)); return }
                if ($shape -eq 'branch-to-call') { return }
                if ($shape -eq 'branch') {
                    $else = $il.Create($op::Ldstr, "$($c.Name)")
                    $join = $il.Create($op::Nop)
                    $il.Append($il.Create($op::Ldsfld, $fieldI)); $il.Append($il.Create($op::Brtrue, $else))
                    $il.Append($il.Create($op::Ldstr, 'other.dll')); $il.Append($il.Create($op::Br, $join))
                    $il.Append($else); $il.Append($join)
                    return
                }
                $il.Append($il.Create($op::Ldstr, "$($c.Name)"))
            }
            if ($shape -eq 'after-branch') {
                $start = $il.Create($op::Ldstr, "$($c.Name)")
                $end = $il.Create($op::Nop)
                $il.Append($il.Create($op::Ldsfld, $fieldI)); $il.Append($il.Create($op::Brtrue, $start)); $il.Append($il.Create($op::Br, $end))
                $il.Append($start)
            } elseif ($c.Api -ne 'Resolver' -and $c.Api -ne 'Resolving') { & $pushName }
            switch ($c.Api) {
                'LoadLibrary' { $il.Append($il.Create($op::Call, (& $declare $(if ($c.Module) { $c.Module } else { 'kernel32.dll' }) 'LoadLibraryW' $ptr @($str)))); $il.Append($il.Create($op::Pop)) }
                'LoadLibraryEx' {
                    $il.Append($il.Create($op::Ldsfld, (New-Object Mono.Cecil.FieldReference 'Zero', $ptr, $ptr)))
                    if ("$($c.Flags)" -eq 'field') { $il.Append($il.Create($op::Ldsfld, $fieldI)) } else { $il.Append($il.Create($op::Ldc_I4, [int]$c.Flags)) }
                    $il.Append($il.Create($op::Call, (& $declare 'kernel32' 'LoadLibraryExW' $ptr @($str, $ptr, $ts.UInt32)))); $il.Append($il.Create($op::Pop))
                }
                'Load' {
                    $load = $il.Create($op::Call, (& $method $nat 'Load' $ptr @($str)))
                    if ($shape -eq 'branch-to-call') {
                        $else = $il.Create($op::Ldstr, "$($c.Name)")
                        $il.Append($il.Create($op::Ldsfld, $fieldI)); $il.Append($il.Create($op::Brtrue, $else))
                        $il.Append($il.Create($op::Ldstr, 'other.dll')); $il.Append($il.Create($op::Br, $load))
                        $il.Append($else)
                    }
                    $il.Append($load); $il.Append($il.Create($op::Pop))
                }
                'TryLoad' {
                    $v = New-Object Mono.Cecil.Cil.VariableDefinition $ptr
                    $body.Body.Variables.Add($v)
                    $il.Append($il.Create($op::Ldloca, $v))
                    $il.Append($il.Create($op::Call, (& $method $nat 'TryLoad' $ts.Boolean @($str, (New-Object Mono.Cecil.ByReferenceType $ptr))))); $il.Append($il.Create($op::Pop))
                }
                'LoadFor' {
                    $il.Append($il.Create($op::Call, (& $method $asmT 'GetExecutingAssembly' $asmT @())))
                    if (-not $c.ContainsKey('Sp')) {
                        $v = New-Object Mono.Cecil.Cil.VariableDefinition $nullT
                        $body.Body.Variables.Add($v)
                        $il.Append($il.Create($op::Ldloca, $v)); $il.Append($il.Create($op::Initobj, $nullT)); $il.Append($il.Create($op::Ldloc, $v))
                    } else {
                        if ("$($c.Sp)" -eq 'field') { $il.Append($il.Create($op::Ldsfld, $fieldI)) } else { $il.Append($il.Create($op::Ldc_I4, [int]$c.Sp)) }
                        $il.Append($il.Create($op::Newobj, (& $method $nullT '.ctor' $void @($spRef) -This)))
                    }
                    $il.Append($il.Create($op::Call, (& $method $nat 'Load' $ptr @($str, $asmT, $nullT)))); $il.Append($il.Create($op::Pop))
                }
                'FromPath' { $il.Append($il.Create($op::Callvirt, (& $method $alc 'LoadUnmanagedDllFromPath' $ptr @($str) -This))); $il.Append($il.Create($op::Pop)) }
                'Resolver' {
                    $il.Append($il.Create($op::Ldnull)); $il.Append($il.Create($op::Ldnull))
                    $il.Append($il.Create($op::Call, (& $method $nat 'SetDllImportResolver' $void @($asmT, $ts.Object))))
                }
                'Resolving' {
                    $il.Append($il.Create($op::Ldnull)); $il.Append($il.Create($op::Ldnull))
                    $il.Append($il.Create($op::Callvirt, (& $method $alc 'add_ResolvingUnmanagedDll' $void @($ts.Object) -This)))
                }
            }
            if ($end) { $il.Append($end) }
        }
        $il.Append($il.Create($op::Ret))
        if ($OverrideLoad) {
            $lt = New-Object Mono.Cecil.TypeDefinition 'Acme', 'PluginContext', ([Mono.Cecil.TypeAttributes]'Public, Class'), $alc
            $mod.Types.Add($lt)
            $m = New-Object Mono.Cecil.MethodDefinition 'LoadUnmanagedDll', ([Mono.Cecil.MethodAttributes]'Family, Virtual, HideBySig'), $ptr
            $m.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition $str))
            $i2 = $m.Body.GetILProcessor()
            $i2.Append($i2.Create($op::Ldsfld, (New-Object Mono.Cecil.FieldReference 'Zero', $ptr, $ptr))); $i2.Append($i2.Create($op::Ret))
            $lt.Methods.Add($m)
        }
        if ($kind -eq [Mono.Cecil.ModuleKind]::Console) { $mod.EntryPoint = $body }
        $asm.Write($Path)
    } finally { $asm.Dispose() }
}

# Breaks the metadata of an assembly. Its header still says that it is managed.
function Set-Damaged([string]$Path) {
    $b = [IO.File]::ReadAllBytes($Path)
    for ($i = 0; $i -lt $b.Length - 4; $i++) { if ($b[$i] -eq 0x42 -and $b[$i + 1] -eq 0x53 -and $b[$i + 2] -eq 0x4A -and $b[$i + 3] -eq 0x42) { $b[$i] = 0; break } }
    [IO.File]::WriteAllBytes($Path, $b)
}

# A new target. -Files: relative path -> what to put there:
#   hashtable  arguments of New-ManagedFile;  'native', 'native32'  a PE without managed code;  other text  the text
function New-ManagedTarget([hashtable]$Files) {
    $root = Join-Path $script:MfRoot ([guid]::NewGuid().ToString('N').Substring(0, 12))
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    foreach ($k in $Files.Keys) {
        $f = Join-Path $root $k.Replace('/', $script:MfSep)
        $d = [IO.Path]::GetDirectoryName($f)
        if (-not [IO.Directory]::Exists($d)) { [void][IO.Directory]::CreateDirectory($d) }
        $v = $Files[$k]
        if ($v -is [hashtable]) { New-ManagedFile -Path $f @v }
        elseif ($v -eq 'native') { New-NativeFile $f }
        elseif ($v -eq 'native32') { New-NativeFile $f -X86 }
        else { [IO.File]::WriteAllText($f, "$v") }
    }
    return $root
}

$script:MfUsers = 'S-1-5-32-545'
$script:MfAddFile = "allow:$($script:MfUsers):0x1200ab"      # read, execute and AddFile
$script:MfAddFolder = "allow:$($script:MfUsers):0x1200ad"    # read, execute and AddSubdirectory
$script:MfModify = "allow:$($script:MfUsers):0x1301bf"
$script:MfConfig = '{ "runtimeOptions": { "tfm": "net8.0", "framework": { "name": "Microsoft.NETCore.App", "version": "8.0.0" } } }'

# Runs a check on -Root with the host mocked.
#   -Acl       path below the root ('' is the root), or a full path, -> ACEs 'allow|deny:SID:mask[:io]',
#              'NULL' for a missing DACL, 'DENY' for one that is not read. Not named: read and execute
#              for Users, full control for Administrators (the ACL of Program Files)
#   -Run       relative path of a program -> 'system', 'service-account' or 'elevated': a service runs it
#   -Unsure    with -Run: the registration is not established
#   -Dotnet    command lines a LocalSystem service starts, {root} is replaced
#   -PathDir   machine PATH directories a standard user can write
#   -PathGap   machine PATH entries on a share, in front of them
#   -System    names in the system directory; -System32Bit  names of the 32-bit one when it differs
#   -Env       NAME=value of the service environment; -Machine  name -> value
#   -Outside   files and folders ('...\') outside the target, below C:\Acme, C:\ProgramData or C:\Windows
#   -Links     path -> target of a link
#   -KeepCache does not clear the caches of the module between two runs
#   -Budget    how many times the time budget still answers 'go on', -1 for ever
function Invoke-Managed {
    param(
        [string]$Root, [string]$Check = 'Test-TcpkPInvokeSurface', [hashtable]$Arguments = @{}, [hashtable]$Acl = @{}, [hashtable]$Run = @{}, [string]$Unsure = '', [string[]]$Dotnet = @(),
        [string[]]$PathDir = @(), [string[]]$PathGap = @(), [string[]]$System = @('version.dll'), [AllowNull()]$System32Bit = $null, [string[]]$Env = @(), [hashtable]$Machine = @{},
        [string]$Services = 'evaluated', [string]$Tasks = 'evaluated', [string[]]$Outside = @(), [hashtable]$Links = @{}, [int]$Budget = -1, [switch]$NotWindows, [switch]$KeepCache, [scriptblock]$Then = { }
    )
    $map = @{}
    foreach ($k in $Acl.Keys) {
        $p = $k
        if ($k -notmatch '^[A-Za-z]:|^/') { $p = (Join-Path $Root $k.Replace('/', $script:MfSep)) }
        $map[$p.TrimEnd('\', '/').ToLowerInvariant()] = $Acl[$k]
    }
    if (-not $Arguments.ContainsKey('Path')) { $Arguments['Path'] = $Root }
    if ($null -eq $System32Bit) { $System32Bit = $System }
    $fx = @{
        Root = $Root; Check = $Check; Arguments = $Arguments; Acl = $map; Run = $Run; Unsure = $Unsure; Dotnet = @($Dotnet | ForEach-Object { $_.Replace('{root}', $Root) }); PathDir = $PathDir; PathGap = $PathGap
        System = $System; System32Bit = @($System32Bit); Env = $Env; Machine = $Machine; Services = $Services; Tasks = $Tasks; Budget = $Budget; Win = (-not $NotWindows); Then = $Then; Outside = $Outside; Links = $Links; Keep = [bool]$KeepCache
        Opened = (New-Object 'System.Collections.Generic.List[string]'); AclRead = (New-Object 'System.Collections.Generic.List[string]')
    }
    $script:MfOpened = $fx.Opened
    $script:MfAclRead = $fx.AclRead
    InModuleScope TCPK -Parameters @{ tFx = $fx } {
        param($tFx)
        $script:TT = $tFx
        Mock Test-TcpkDllResolveOnWindows { $script:TT.Win }
        Mock Test-TcpkDllResolveOs64 { $true }
        Mock Get-TcpkKnownDllObjectNames { ,[string[]]@('kernel32.dll', 'user32.dll', 'ntdll.dll') }
        Mock Get-TcpkKnownDllRegistryNames { ,[string[]]@() }
        Mock Test-TcpkDllInSystemDirs {
            if (-not $script:TT.Win) { return $null }
            if ($Bitness -eq '32') { return ($script:TT.System32Bit -contains $Stem) }
            return ($script:TT.System -contains $Stem)
        }
        Mock Test-TcpkLoadPointRootTooBroad { $false }
        Mock Test-TcpkCheckBudgetExpired {
            if ($script:TT.Budget -lt 0) { return $false }
            if ($script:TT.Budget -eq 0) { return $true }
            $script:TT.Budget--
            return $false
        }
        Mock Get-TcpkFileAceList {
            $script:TT.Opened.Add("$Path")
            $script:TT.AclRead.Add("$Path")
            $spec = $script:TT.Acl["$Path".TrimEnd('\', '/').ToLowerInvariant()]
            if ($spec -eq 'DENY') { return [pscustomobject]@{ Ok = $false; NullDacl = $false; Aces = @() } }
            if ($spec -eq 'NULL') { return (Get-TcpkKeyAceList -Sddl 'D:NO_ACCESS_CONTROL') }
            if (-not $spec) { $spec = @('allow:S-1-5-32-545:0x1200a9') }
            $aces = @(foreach ($a in @(@($spec) + 'allow:S-1-5-32-544:0x1f01ff')) {
                $f = $a.Split(':')
                [pscustomobject]@{ Type = $f[0]; Sid = $f[1]; Mask = [Convert]::ToInt32($f[2], 16); InheritOnly = ($f.Count -gt 3); ObjectInherit = $false }
            })
            [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = $aces }
        }
        $index = @{}
        foreach ($n in $tFx.Run.Keys) {
            Add-TcpkLoaderEntry -Map $index -Key (ConvertTo-TcpkLoaderKey ([IO.Path]::Combine($tFx.Root, $n))) `
                -Context (New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class $tFx.Run[$n] -Unsure $tFx.Unsure)
        }
        $script:TT.Index = [pscustomobject]@{ Map = $index; Services = $tFx.Services; Tasks = $tFx.Tasks; ServiceDlls = 'evaluated' }
        Mock Get-TcpkLoaderHostIndex { $script:TT.Index }
        Mock Get-TcpkTargetComHosts { [pscustomobject]@{ State = 'evaluated'; Hosts = @(); Unread = @() } }
        Mock Get-TcpkJavaHostCommands {
            [pscustomobject]@{ Services = $script:TT.Services; Tasks = $script:TT.Tasks; Commands = @(foreach ($c in $script:TT.Dotnet) {
                $img = $c.TrimStart('"').Split('"')[0]
                [pscustomobject]@{ Kind = 'service'; Name = 'AcmeNet'; Image = $img; CommandLine = $c; WorkDir = ''; Contexts = @((New-TcpkLoaderContext -Kind 'service' -Name 'AcmeNet' -Account 'LocalSystem' -Class 'system')) }
            }) }
        }
        Mock Get-TcpkDotnetService { [pscustomobject]@{ PerUser = $false; Class = 'system' } }
        Mock Get-TcpkMachinePathPlantDirs { $i = 5; foreach ($d in $script:TT.PathDir) { [pscustomobject]@{ Dir = $d; Exists = $true; Anchor = $d; By = 'Users: WriteData/AddFile'; Index = $i }; $i++ } }
        Mock Get-TcpkMachinePathGaps { foreach ($d in $script:TT.PathGap) { [pscustomobject]@{ Dir = $d; Index = 1; Why = 'network' } } }
        Mock Get-TcpkPathFirstHolder { -1 }
        Mock Get-TcpkNamedUserWrite { [pscustomobject]@{ User = ''; Unknown = @(); Contexts = @() } }
        Mock Get-TcpkImageLoadPolicy { $null }
        Mock Get-TcpkImporterImageLoadPolicy { [pscustomobject]@{ MicrosoftSignedOnly = $false; PreferSystem32 = $false; Token = '' } }
        Mock Get-TcpkLogonStartNote { $null }
        # Paths outside the target are a model, so that C:\ paths work on every system.
        function script:TtOut([string]$x) { $x -ieq 'C:\' -or ($x -match '^C:\\(?:Acme|ProgramData|Windows)(?:\\|$)' -and -not $x.StartsWith($script:TT.Root, 'OrdinalIgnoreCase')) }
        function script:TtKind([string]$x) {
            if (-not (TtOut $x)) { if ([IO.File]::Exists($x)) { return 'file' } elseif ([IO.Directory]::Exists($x)) { return 'directory' } else { return 'missing' } }
            if ($script:TT.Outside -contains $x) { return 'file' }
            $y = $x.TrimEnd('\') + '\'
            if ($y -ieq 'C:\ProgramData\' -or $y -ieq 'C:\' -or @($script:TT.Outside | Where-Object { $_.StartsWith($y, 'OrdinalIgnoreCase') }).Count) { return 'directory' }
            return 'missing'
        }
        Mock Test-Path {
            $x = "$LiteralPath$Path"
            $script:TT.Opened.Add($x)
            $k = TtKind $x
            if ("$PathType" -eq 'Leaf') { return ($k -eq 'file') }
            if ("$PathType" -eq 'Container') { return ($k -eq 'directory') }
            return ($k -ne 'missing')
        }
        # The real one cuts paths with System.IO.Path, which knows no backslash off Windows. The decision is
        # the module's.
        Mock Get-TcpkPlantGrants {
            $leaf = Get-TcpkWinPathDir $Path
            $anchor = $leaf
            while ($anchor -and (TtKind $anchor) -ne 'directory') { $anchor = Get-TcpkWinPathDir $anchor }
            if (-not $anchor) { return [pscustomobject]@{ Ok = $true; Anchor = $null; Needed = $null; Grants = @() } }
            $needed = 'AppendData/AddSubdirectory'
            if ($anchor -eq $leaf) { $needed = 'WriteData/AddFile' }
            $list = Get-TcpkFileAceList -Path $anchor
            $g = @()
            if ($list.Ok) { $g = @(Format-TcpkFileGrants -List $list -Bits $script:TcpkPlantRights -Want (0x000C0000 -bor $script:TcpkPlantRights[$needed])) }
            [pscustomobject]@{ Ok = [bool]$list.Ok; Anchor = $anchor; Needed = $needed; Grants = $g }
        }
        Mock Get-TcpkServiceDllLinkTarget { if ($script:TT.Links.ContainsKey($Path)) { $script:TT.Links[$Path] } else { '' } }
        Mock Get-TcpkServiceDllFileState { $script:TT.Opened.Add("$Path"); TtKind $Path }
        Mock Get-TcpkServiceEnvironment {
            $v = @(foreach ($e in $script:TT.Env) { $x = $e.Split([char[]]'=', 2); New-TcpkLoaderEnvVar -Name $x[0] -Value $x[1] -RawValue $x[1] -Source 'service' -Origin 'HKLM\AcmeSvc\Environment' })
            [pscustomobject]@{ Ok = $true; Found = ($v.Count -gt 0); ServiceName = $ServiceName; Key = 'HKLM\AcmeSvc'; Kind = 'MultiString'; Vars = $v; Error = ''; Note = '' }
        }
        Mock Get-TcpkMachineEnvironment {
            $v = @(foreach ($n in @($script:TT.Machine.Keys)) { New-TcpkLoaderEnvVar -Name $n -Value $script:TT.Machine[$n] -RawValue $script:TT.Machine[$n] -Source 'machine' -Origin 'HKLM\machine' -Ambient $true })
            [pscustomobject]@{ Ok = $true; Key = 'HKLM\machine'; Vars = $v; Error = '' }
        }
        if (-not $tFx.Keep) { Clear-TcpkDllResolveCache -IncludeHostConstant; Clear-TcpkLoaderContextCache -IncludeHost }
        . ([scriptblock]::Create($tFx.Then.ToString()))
        try { $a = $tFx.Arguments; & $tFx.Check @a }
        finally { if (-not $tFx.Keep) { Clear-TcpkDllResolveCache -IncludeHostConstant; Clear-TcpkLoaderContextCache -IncludeHost } }
    }
}
function Select-Rule([object[]]$Found, [string]$Rule) { @($Found | Where-Object { $_ -and $_.RuleId -eq $Rule }) }
function Select-Above([object[]]$Found) { @($Found | Where-Object { $_ -and $_.Severity -ne 'INFO' }) }
# The one finding of a rule, and nothing else above INFO.
function Get-OnlyFinding([object[]]$Found, [string]$Rule) {
    $r = @(Select-Rule $Found $Rule)
    $r.Count | Should -Be 1 -Because "got: $(@($Found | Where-Object { $_ } | ForEach-Object { "$($_.RuleId)/$($_.Severity)/$($_.Title)/$($_.Evidence)" }) -join ' ## ')"
    @(Select-Above $Found | Where-Object { $_.RuleId -ne $Rule }).Count | Should -Be 0
    return $r[0]
}
