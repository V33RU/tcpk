#requires -Version 5.1
# Test-TcpkReflectionLoading and the dllload.* rules: where a .NET assembly loads code from at run
# time, for whom, and who can put a file there.
#
# The IL is real: one fixture is compiled from C# with Add-Type, one is written with Mono.Cecil (MEF
# DirectoryCatalog, ConfigurationManager and a Costura resource, so no stand-in type is loaded into
# this process). The host is not: the machine environment, who runs the program and what a standard
# user can write are stand-ins, so the file runs on Linux. The last Describe reads the real ACLs of
# stock Windows folders and runs on Windows only.

BeforeDiscovery {
    $script:OnWin = ([IO.Path]::DirectorySeparatorChar -eq '\')
}

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    $script:OnWin = ([IO.Path]::DirectorySeparatorChar -eq '\')
    $script:Work = Join-Path ([IO.Path]::GetTempPath()) ('tcpk-mlp-' + [guid]::NewGuid().ToString('N'))
    $script:Fx = Join-Path $script:Work 'app'
    New-Item -ItemType Directory -Path $script:Fx -Force | Out-Null
    $script:Cecil = [bool](InModuleScope TCPK { Initialize-TcpkCecil })
    $script:Dll = Join-Path $script:Fx 'Acme.Plugins.dll'
    $script:Mef = Join-Path $script:Fx 'Acme.Mef.dll'
    $script:FxError = ''

    # C# 5: PowerShell 5.1 compiles this too.
    $src = @'
using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
namespace TcpkFixture.Mlp {
    public static class Loader {
        [DllImport("kernel32", CharSet = CharSet.Unicode)] static extern IntPtr LoadLibraryW(string path);
        public static void PdFile() { Assembly.LoadFrom(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Acme\\Plugins\\core.dll")); }
        public static void PdDir() { foreach (string f in Directory.GetFiles(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Acme", "Addins"), "*.dll")) { Assembly.LoadFrom(f); } }
        public static void InTree() { foreach (string f in Directory.EnumerateFiles(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "plugins"), "*.dll")) { Assembly.LoadFile(f); } }
        public static void PfFile() { Assembly.LoadFrom(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Acme Shared\\shared.dll")); }
        public static void SysFile() { Assembly.LoadFrom(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "acmeext.dll")); }
        public static void RootDir() { foreach (string f in Directory.GetFiles("C:\\AcmeRoot\\Plugins", "*.dll")) { Assembly.LoadFrom(f); } }
        public static void Temp() { string p = Path.Combine(Path.GetTempPath(), "acme_native.dll"); File.WriteAllBytes(p, new byte[] { 1 }); LoadLibraryW(p); }
        public static void TempRandom() { string p = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName()); File.WriteAllBytes(p, new byte[] { 1 }); Assembly.LoadFile(p); }
        public static void Profile() { Assembly.LoadFrom(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Acme\\user.dll")); }
        public static void FromParam(string p) { Assembly.LoadFrom(p); }
        public static void Share() { Assembly.LoadFrom("\\\\fileserver\\share\\acme.dll"); }
        public static void Verified() { string p = "C:\\AcmeVerified\\v.dll"; AssemblyName.GetAssemblyName(p); Assembly.LoadFrom(p); }
        public static void TwiceA() { string p = "C:\\AcmeTwice\\t.dll"; AssemblyName.GetAssemblyName(p); Assembly.LoadFrom(p); }
        public static void TwiceB() { Assembly.LoadFrom("C:\\AcmeTwice\\t.dll"); }
        public static void Lambda() { Array.ForEach(Directory.GetFiles("C:\\AcmeLambda", "*.dll"), LoadOne); }
        static void LoadOne(string f) { Assembly.LoadFrom(f); }
        public static void Bytes() { Assembly.Load(File.ReadAllBytes("C:\\AcmeBytes\\b.dll")); }
        public static void Relative() { Assembly.LoadFrom("plugins\\rel.dll"); }
        public static void NativeFull() { LoadLibraryW("C:\\AcmeNative\\n.dll"); }
        public static void TwoStores() { string p = "C:\\AcmeOne\\a.dll"; if (DateTime.Now.Ticks > 0) { p = "C:\\AcmeTwo\\b.dll"; } Assembly.LoadFrom(p); }
        public static void Logs(string p) { foreach (string f in Directory.GetFiles("C:\\AcmeLogs", "*.log")) { File.Delete(f); } Assembly.LoadFrom(p); }
        public static void Resolver() { AppDomain.CurrentDomain.AssemblyResolve += OnResolve; }
        static Assembly OnResolve(object s, ResolveEventArgs e) { return null; }
    }
}
'@
    try { Add-Type -TypeDefinition $src -OutputAssembly $script:Dll -OutputType Library -IgnoreWarnings -ErrorAction Stop }
    catch { $script:FxError = $_.Exception.Message }

    # Acme.Mef.dll: Catalog() news a DirectoryCatalog on a relative directory; Config() lists the
    # directory an appSettings key names and loads the first file; a Costura resource.
    if ($script:Cecil) {
        try {
            $asm = [Mono.Cecil.AssemblyDefinition]::CreateAssembly((New-Object Mono.Cecil.AssemblyNameDefinition('Acme.Mef', [version]'1.0.0.0')), 'Acme.Mef', [Mono.Cecil.ModuleKind]::Dll)
            $mod = $asm.MainModule
            $ref = { param($Name) $r = New-Object Mono.Cecil.AssemblyNameReference($Name, [version]'4.0.0.0'); $mod.AssemblyReferences.Add($r); $r }
            $dc = New-Object Mono.Cecil.TypeReference('System.ComponentModel.Composition.Hosting', 'DirectoryCatalog', $mod, (& $ref 'System.ComponentModel.Composition'))
            $ctor = New-Object Mono.Cecil.MethodReference('.ctor', $mod.TypeSystem.Void, $dc)
            $ctor.HasThis = $true
            $ctor.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($mod.TypeSystem.String)))
            $nvc = New-Object Mono.Cecil.TypeReference('System.Collections.Specialized', 'NameValueCollection', $mod, (& $ref 'System'))
            $cm = New-Object Mono.Cecil.TypeReference('System.Configuration', 'ConfigurationManager', $mod, (& $ref 'System.Configuration'))
            $getAs = New-Object Mono.Cecil.MethodReference('get_AppSettings', $nvc, $cm)
            $getItem = New-Object Mono.Cecil.MethodReference('get_Item', $mod.TypeSystem.String, $nvc)
            $getItem.HasThis = $true
            $getItem.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($mod.TypeSystem.String)))
            $getFiles = $mod.ImportReference([System.IO.Directory].GetMethod('GetFiles', [type[]]@([string], [string])))
            $loadFrom = $mod.ImportReference([System.Reflection.Assembly].GetMethod('LoadFrom', [type[]]@([string])))
            $t = New-Object Mono.Cecil.TypeDefinition('TcpkFixture.Mlp', 'Mef', ([Mono.Cecil.TypeAttributes]'Public, Abstract, Sealed'), $mod.TypeSystem.Object)
            $mod.Types.Add($t)
            $op = [Mono.Cecil.Cil.OpCodes]
            $m = New-Object Mono.Cecil.MethodDefinition('Catalog', ([Mono.Cecil.MethodAttributes]'Public, Static'), $mod.TypeSystem.Void)
            $il = $m.Body.GetILProcessor()
            $il.Append($il.Create($op::Ldstr, '..\Shared\Extensions')); $il.Append($il.Create($op::Newobj, $ctor)); $il.Append($il.Create($op::Pop)); $il.Append($il.Create($op::Ret))
            $t.Methods.Add($m)
            $m = New-Object Mono.Cecil.MethodDefinition('Config', ([Mono.Cecil.MethodAttributes]'Public, Static'), $mod.TypeSystem.Void)
            $il = $m.Body.GetILProcessor()
            $il.Append($il.Create($op::Call, $getAs)); $il.Append($il.Create($op::Ldstr, 'PluginDir')); $il.Append($il.Create($op::Callvirt, $getItem))
            $il.Append($il.Create($op::Ldstr, '*.dll')); $il.Append($il.Create($op::Call, $getFiles)); $il.Append($il.Create($op::Ldc_I4_0)); $il.Append($il.Create($op::Ldelem_Ref))
            $il.Append($il.Create($op::Call, $loadFrom)); $il.Append($il.Create($op::Pop)); $il.Append($il.Create($op::Ret))
            $t.Methods.Add($m)
            $mod.Resources.Add((New-Object Mono.Cecil.EmbeddedResource('costura64.acme_costura.dll.compressed', [Mono.Cecil.ManifestResourceAttributes]::Public, [byte[]]@(1, 2, 3))))
            $asm.Write($script:Mef)
            $asm.Dispose()
        } catch { $script:FxError = "$($script:FxError) Cecil fixture: $($_.Exception.Message)" }
    }
    $script:FxReady = $script:Cecil -and [IO.File]::Exists($script:Dll) -and [IO.File]::Exists($script:Mef)
    $script:Cfg = Join-Path $script:Work 'AcmeSvc.exe.config'
    [IO.File]::WriteAllText($script:Cfg, '<?xml version="1.0"?><configuration><appSettings><add key="PluginDir" value="C:\AcmeCfg\Plugins"/></appSettings></configuration>')

    # Runs $Block in the module with the host replaced. $Data: Loader 'none' (default), 'system',
    # 'incomplete', 'per-user'; Hosts @() for no program found; Facts path -> 'missing' | 'replaceable'
    # | 'stock' | 'unread'; any other path gives $null. Writes the findings, and the paths
    # Get-TcpkStartedFileFacts was asked about go to $script:Asked.
    function Invoke-Mlp {
        param([hashtable]$Data = @{}, [Parameter(Mandatory)][scriptblock]$Block)
        $fx = @{ Data = $Data; Fx = $script:Fx; Dll = $script:Dll; Mef = $script:Mef; Cfg = $script:Cfg }
        InModuleScope TCPK -Parameters @{ tFx = $fx; tBlock = $Block } {
            param($tFx, $tBlock)
            $script:TT = $tFx
            $script:TT.Asked = New-Object 'System.Collections.Generic.List[string]'
            Clear-TcpkCecilCache
            Mock Test-TcpkDllResolveOnWindows { $true }
            Mock Get-TcpkMachineFixedEnv {
                [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}; Values = @{ SystemRoot = 'C:\Windows'; windir = 'C:\Windows'; SystemDrive = 'C:'
                    ProgramData = 'C:\ProgramData'; ALLUSERSPROFILE = 'C:\ProgramData'; PUBLIC = 'C:\Users\Public'
                    ProgramFiles64 = 'C:\Program Files'; ProgramFiles86 = 'C:\Program Files (x86)'
                    CommonProgramFiles64 = 'C:\Program Files\Common Files'; CommonProgramFiles86 = 'C:\Program Files (x86)\Common Files' } }
            }
            Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'x'; Vars = @(); Error = '' } }
            Mock Get-TcpkLoadPointRoot { 'C:\Program Files\Acme' }
            Mock Get-TcpkManagedHostPrograms {
                $p = @('C:\Program Files\Acme\AcmeSvc.exe')
                if ($script:TT.Data.ContainsKey('Hosts')) { $p = @($script:TT.Data.Hosts) }
                [pscustomobject]@{ Paths = $p; Known = [bool]$p.Count; Why = '' }
            }
            Mock Get-TcpkManagedConfigPath { $script:TT.Cfg }
            Mock Get-TcpkImporterLoaderContext {
                $complete = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated'
                switch ("$($script:TT.Data.Loader)") {
                    'system'     { New-TcpkLoaderSummary -Contexts @(New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class 'system') -HostToken $complete }
                    'per-user'   { New-TcpkLoaderSummary -Contexts @(New-TcpkLoaderContext -Kind 'service' -Name 'AcmeUser' -Account 'LocalSystem' -Class 'system') -HostToken $complete }
                    'incomplete' { New-TcpkLoaderSummary -Contexts @() -HostToken 'services:evaluated,tasks:partial,service-dlls:evaluated,com:evaluated' }
                    default      { New-TcpkLoaderSummary -Contexts @() -HostToken $complete }
                }
            }
            # Type of the service: 0x10 own process, 0x50 the per-user template.
            Mock Get-TcpkRegValueRaw {
                $v = 0x10; if ($Key -like '*\AcmeUser') { $v = 0x50 }
                [pscustomobject]@{ Ok = $true; KeyExists = $true; Found = $true; Key = $Key; Name = $Name; View = '64'; Kind = 'DWord'; Value = $v; Error = '' }
            }
            Mock Get-TcpkDllDirBar { if ("$Dir" -like '\\*') { 'network' } else { '' } }
            Mock Get-TcpkStartedFileFacts {
                $script:TT.Asked.Add($Path)
                $f = $null
                if ($script:TT.Data.Facts) { $f = $script:TT.Data.Facts[$Path] }
                if (-not $f) { return $null }
                if ($f -eq 'unread') { $Open.Add("permissions of $Path ($What)"); return $null }
                $dir = Get-TcpkWinPathDir $Path
                $tok = @('item=file', "file=$f", 'writable-by=BUILTIN\Users')
                $state = $f; $stock = ''
                if ($f -eq 'stock') { $state = 'missing'; $stock = ' NOTE: default.'; $tok = @('item=file', 'file=missing', 'writable-by=BUILTIN\Users', 'creatable-under=C:\', 'acl=windows-default') }
                [pscustomobject]@{ State = $state; Dir = $dir; Who = 'BUILTIN\Users'; Tokens = $tok; Text = 'A standard user can.'; Stock = $stock }
            }
            & ([scriptblock]::Create($tBlock.ToString()))
        }
    }
    $script:Pick = {
        param($Found, [string]$Rule, [string]$Subject)
        @($Found | Where-Object { $_.RuleId -eq $Rule -and "$($_.Subject)" -eq $Subject })
    }
    $script:Plant = @{
        'C:\ProgramData\Acme\Plugins\core.dll' = 'missing'; 'C:\ProgramData\Acme\Addins\tcpk-probe.dll' = 'missing'
        'C:\AcmeRoot\Plugins\tcpk-probe.dll' = 'stock'; 'C:\Windows\Temp\acme_native.dll' = 'stock'
        'C:\Windows\Temp\Costura\tcpk-probe\acme_costura.dll' = 'stock'; 'C:\AcmeVerified\v.dll' = 'replaceable'
        'C:\AcmeTwice\t.dll' = 'missing'; 'C:\AcmeLambda\tcpk-probe.dll' = 'missing'; 'C:\AcmeCfg\Plugins\tcpk-probe.dll' = 'missing'
        'C:\AcmeNative\n.dll' = 'missing'; 'C:\Program Files\Acme\plugins\tcpk-probe.dll' = 'missing'
    }
}

AfterAll {
    if ($script:Work -and (Test-Path -LiteralPath $script:Work)) { Remove-Item -LiteralPath $script:Work -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Load calls read from the IL' {
    BeforeEach { if (-not $script:FxReady) { Set-ItResult -Skipped -Because "fixtures not built: $($script:FxError)" } }

    It '<Method>: <Kind> via <Via>, <Text>' -ForEach @(
        @{ Method = 'PdFile'; Kind = 'file'; Via = 'direct'; Text = '{folder:CommonApplicationData}\Acme\Plugins\core.dll' }
        @{ Method = 'PdDir'; Kind = 'dir'; Via = 'element'; Text = '{folder:CommonApplicationData}\Acme\Addins' }
        @{ Method = 'InTree'; Kind = 'dir'; Via = 'element'; Text = '{appbase}\plugins' }
        @{ Method = 'Temp'; Kind = 'native'; Via = 'direct'; Text = '{temp}\acme_native.dll' }
        @{ Method = 'TempRandom'; Kind = 'file'; Via = 'direct'; Text = '{temp}\{random}' }
        @{ Method = 'FromParam'; Kind = 'file'; Via = 'direct'; Text = '{param:0}' }
        @{ Method = 'Lambda'; Kind = 'dir'; Via = 'cooccur'; Text = 'C:\AcmeLambda' }
        @{ Method = 'TwoStores'; Kind = 'file'; Via = 'direct'; Text = '{dynamic:local-stores}' }
        @{ Method = 'Bytes'; Kind = 'bytes'; Via = 'direct'; Text = '' }
        @{ Method = 'Resolver'; Kind = 'handler'; Via = 'direct'; Text = '' }
    ) {
        $r = InModuleScope TCPK -Parameters @{ p = $script:Dll } { param($p) Get-TcpkManagedLoadSites -DllPath $p }
        $r.Ok | Should -BeTrue
        $s = @($r.Sites | Where-Object { $_.Method -eq $Method -and $_.Kind -ne 'write' })
        $s.Count | Should -Be 1
        "$($s[0].Kind) $($s[0].Via) $($s[0].Text)".Trim() | Should -Be "$Kind $Via $Text".Trim()
    }
    It 'gives the pattern of a listing and the write before a temp load' {
        $r = InModuleScope TCPK -Parameters @{ p = $script:Dll } { param($p) Get-TcpkManagedLoadSites -DllPath $p }
        @($r.Sites | Where-Object { $_.Method -eq 'PdDir' })[0].Pattern | Should -Be '*.dll'
        $w = @($r.Sites | Where-Object { $_.Method -eq 'Temp' -and $_.Kind -eq 'write' })
        "$($w[0].Api) $($w[0].Text)" | Should -Be 'File.WriteAllBytes {temp}\acme_native.dll'
    }
    It 'leaves out a listing that cannot return a DLL beside a load it does not reach' {
        $r = InModuleScope TCPK -Parameters @{ p = $script:Dll } { param($p) Get-TcpkManagedLoadSites -DllPath $p }
        @($r.Sites | Where-Object { $_.Method -eq 'Logs' -and $_.Kind -eq 'file' }).Count | Should -Be 1
        @($r.Sites | Where-Object { $_.Method -eq 'Logs' -and $_.Kind -eq 'dir' }) | Should -BeNullOrEmpty
    }
    It 'names a signature or strong-name check before the load' {
        $r = InModuleScope TCPK -Parameters @{ p = $script:Dll } { param($p) Get-TcpkManagedLoadSites -DllPath $p }
        @($r.Sites | Where-Object { $_.Method -eq 'Verified' })[0].Verify | Should -Be 'GetAssemblyName'
        @($r.Sites | Where-Object { $_.Method -eq 'TwiceB' })[0].Verify | Should -Be ''
    }
    It 'reads a DirectoryCatalog, an appSettings key and a Costura resource' {
        $r = InModuleScope TCPK -Parameters @{ p = $script:Mef } { param($p) Get-TcpkManagedLoadSites -DllPath $p }
        $c = @($r.Sites | Where-Object { $_.Method -eq 'Catalog' })[0]
        "$($c.Kind) $($c.Via) $($c.Text) $($c.Pattern)" | Should -Be 'dir catalog ..\Shared\Extensions *.dll'
        $g = @($r.Sites | Where-Object { $_.Method -eq 'Config' })[0]
        "$($g.Kind) $($g.Via) $($g.Text) $($g.Pattern)" | Should -Be 'dir element {config:PluginDir} *.dll'
        $r.Costura | Should -Be @('64\acme_costura.dll')
    }
    It 'says a native file is not managed, without an error' {
        $f = Join-Path $script:Work 'native.dll'
        [IO.File]::WriteAllBytes($f, [byte[]](0x4D, 0x5A, 0, 0, 1, 2, 3))
        $r = InModuleScope TCPK -Parameters @{ p = $f } { param($p) Get-TcpkManagedLoadSites -DllPath $p }
        "$($r.Managed) $($r.Error)".Trim() | Should -Be 'False'
    }
}

Describe 'A path shape resolved for the program' {
    It '<Case>' -ForEach @(
        @{ Case = 'a machine folder'; S = @('folder', '35', 'x.dll'); Want = 'path C:\ProgramData\x.dll' }
        @{ Case = 'a folder of the profile'; S = @('folder', '28', 'x.dll'); Want = 'per-user' }
        @{ Case = 'the temp directory of the account'; S = @('temp', '', 'x.dll'); Want = 'per-user' }
        @{ Case = 'the temp directory of LocalSystem'; S = @('temp', '', 'x.dll'); Temp = 'C:\Windows\Temp'; Want = 'path C:\Windows\Temp\x.dll' }
        @{ Case = 'a random name'; S = @('random', '', ''); Want = 'random' }
        @{ Case = 'a relative literal'; S = @('literal', 'plugins', 'x.dll'); Want = 'relative' }
        @{ Case = 'the current directory'; S = @('cwd', '', 'x.dll'); Want = 'relative' }
        @{ Case = 'a share'; S = @('literal', '\\srv\share', 'x.dll'); Want = 'network \\srv\share\x.dll' }
        @{ Case = 'a URL'; S = @('literal', 'http://updates.example.test/plugins/x.dll', ''); Want = 'network http://updates.example.test/plugins/x.dll' }
        @{ Case = 'the base directory'; S = @('appbase', '', 'plugins'); Want = 'in-tree C:\Program Files\Acme\plugins' }
        @{ Case = 'out of the base directory with ..'; S = @('appbase', '', '..\..\Shared\x.dll'); Want = 'path C:\Shared\x.dll' }
        @{ Case = 'a rooted second part'; S = @('literal', 'C:\a', 'D:\b\x.dll'); Want = 'path D:\b\x.dll' }
        @{ Case = 'a parameter'; S = @('param', '0', 'x.dll'); Want = 'unknown' }
        @{ Case = 'an appSettings key'; S = @('config', 'PluginDir', 'x.dll'); Want = 'path C:\AcmeCfg\Plugins\x.dll' }
        @{ Case = 'an appSettings key that is not set'; S = @('config', 'Other', 'x.dll'); Want = 'unknown' }
        @{ Case = 'a % the program does not expand'; S = @('literal', '%ProgramData%\Acme', 'x.dll'); Want = 'unknown' }
        @{ Case = 'a % the program expands'; S = @('expand', '%ProgramData%\Acme', 'x.dll'); Want = 'path C:\ProgramData\Acme\x.dll' }
        @{ Case = 'a % of the profile the program expands'; S = @('expand', '%LOCALAPPDATA%\Acme', 'x.dll'); Want = 'per-user' }
        @{ Case = 'a name with spaces and no extension'; S = @('literal', 'C:\Acme Data\Add ins', 'core'); Want = 'path C:\Acme Data\Add ins\core' }
        @{ Case = 'a relative DirectoryCatalog'; S = @('literal', '..\Shared', 'Ext'); Rel = $true; Want = 'path C:\Program Files\Shared\Ext' }
        @{ Case = 'a computed part under the temp directory'; S = @('temp', '', 'x.dll'); Temp = 'C:\Windows\Temp'; Mid = $true; Want = 'partial C:\Windows\Temp\Costura' }
    ) {
        $d = @{ S = $S; Temp = "$Temp"; Rel = [bool]$Rel; Mid = [bool]$Mid }
        $got = Invoke-Mlp -Data @{ Shape = $d } -Block {
            $d = $script:TT.Data.Shape
            $first = switch ($d.S[0]) {
                'expand' { New-TcpkIlShape 'expand' '' @((New-TcpkIlShape 'literal' $d.S[1])) }
                'literal' { New-TcpkIlShape 'literal' $d.S[1] }
                default { New-TcpkIlShape $d.S[0] $d.S[1] }
            }
            $parts = @($first)
            if ($d.Mid) { $parts += @((New-TcpkIlShape 'literal' 'Costura'), (New-TcpkIlShape 'dynamic' 'checksum')) }
            if ($d.S[2]) { $parts += New-TcpkIlShape 'literal' $d.S[2] }
            $shape = New-TcpkIlShape 'combine' '' $parts
            $cfg = Get-TcpkManagedAppSettings -ConfigPath $script:TT.Cfg
            $ctx = @{ AppDir = 'C:\Program Files\Acme'; AppExe = 'C:\Program Files\Acme\AcmeSvc.exe'; AsmFile = 'C:\Program Files\Acme\Acme.Plugins.dll'; Config = $cfg
                Root = 'C:\Program Files\Acme'; Bitness = '64'; TempRoot = $d.Temp; RelBase = '' }
            if ($d.Rel) { $ctx.RelBase = $ctx.AppDir }
            $r = Resolve-TcpkManagedLoadPath -Shape $shape -Ctx $ctx
            $p = $r.Path; if ($r.State -eq 'partial') { $p = $r.Prefix }
            if (@('path', 'partial', 'in-tree', 'network') -contains $r.State) { "$($r.State) $p" } else { $r.State }
        }
        $got | Should -Be $Want
    }
}

Describe 'The grade of a plantable path' {
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'a SYSTEM service, everything measured'; L = 'system'; Sure = $true; Want = 'HIGH Confirmed (IL) boundary' }
        @{ Case = 'a SYSTEM service, a path that is not sure'; L = 'system'; Sure = $false; Want = 'HIGH Inferred' }
        @{ Case = 'a SYSTEM service on a context that is not sure'; L = 'system-unsure'; Sure = $true; Want = 'HIGH Inferred' }
        @{ Case = 'a SYSTEM service, stock permissions'; L = 'system'; Sure = $true; Stock = $true; Want = 'HIGH Confirmed (IL) boundary' }
        @{ Case = 'no program found, lookup incomplete'; L = 'incomplete'; Sure = $true; Want = 'HIGH Inferred incomplete' }
        @{ Case = 'lookup incomplete, stock permissions'; L = 'incomplete'; Sure = $true; Stock = $true; Want = 'none' }
        @{ Case = 'lookup complete, none found'; L = 'none'; Sure = $true; Want = 'MEDIUM Confirmed (IL)' }
        @{ Case = 'lookup complete, a path that is not sure'; L = 'none'; Sure = $false; Want = 'MEDIUM Inferred' }
        @{ Case = 'lookup complete, stock permissions'; L = 'none'; Sure = $true; Stock = $true; Want = 'none' }
    ) {
        $got = InModuleScope TCPK -Parameters @{ l = $L; s = $Sure; k = [bool]$Stock } {
            param($l, $s, $k)
            $complete = 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated'
            $sys = New-TcpkLoaderContext -Kind 'service' -Name 'AcmeSvc' -Account 'LocalSystem' -Class 'system'
            $ldr = switch ($l) {
                'system'        { New-TcpkLoaderSummary -Contexts @($sys) -HostToken $complete }
                'system-unsure' { New-TcpkLoaderSummary -Contexts @($sys) -HostToken $complete }
                'incomplete'    { New-TcpkLoaderSummary -Contexts @() -HostToken "$complete,programs:unknown" }
                default         { New-TcpkLoaderSummary -Contexts @() -HostToken $complete }
            }
            $ldr | Add-Member -NotePropertyName Sure -NotePropertyValue ($l -ne 'system-unsure')
            $g = Get-TcpkManagedLoadGrade -Loader $ldr -Sure $s -Stock $k
            if (-not $g) { return 'none' }
            $t = "$($g.Severity) $($g.Confidence)"
            if ($g.Evidence -match 'boundary=true') { $t += ' boundary' }
            if ($g.Evidence -match 'loader-lookup=incomplete') { $t += ' incomplete' }
            $t
        }
        $got | Should -Be $Want
    }
}

Describe 'Programs that run an assembly' {
    BeforeAll {
        $script:Hp = Join-Path $script:Work 'hosts'
        New-Item -ItemType Directory -Path $script:Hp -Force | Out-Null
        foreach ($n in 'Acme.Core.dll', 'Acme.Ui.dll', 'AcmeSvc.exe', 'Acme.App.dll', 'Acme.App.exe', 'Lone.dll') { [IO.File]::WriteAllText((Join-Path $script:Hp $n), 'x') }
    }
    It '<Case>' -ForEach @(
        @{ Case = 'a program is its own'; Asm = 'AcmeSvc.exe'; Want = 'True AcmeSvc.exe' }
        # Acme.App.dll references it as well, and Acme.App.exe starts Acme.App.dll.
        @{ Case = 'a program reaches a DLL through another DLL'; Asm = 'Acme.Core.dll'; Want = 'True Acme.App.exe,AcmeSvc.exe' }
        @{ Case = 'the start program of .NET'; Asm = 'Acme.App.dll'; Entry = $true; Want = 'True Acme.App.exe' }
        @{ Case = 'nothing references the DLL'; Asm = 'Lone.dll'; Want = 'False ' }
    ) {
        $got = InModuleScope TCPK -Parameters @{ dir = $script:Hp; asm = $Asm; e = [bool]$Entry } {
            param($dir, $asm, $e)
            Mock Get-TcpkManagedAsmInfo {
                $leaf = [IO.Path]::GetFileName($Path)
                $refs = @{ 'Acme.Ui.dll' = @('Acme.Core'); 'AcmeSvc.exe' = @('Acme.Ui', 'mscorlib'); 'Acme.App.dll' = @('Acme.Core') }
                if ($leaf -eq 'Acme.App.exe') { return [pscustomobject]@{ Managed = $false; Name = ''; Refs = @(); Entry = $false } }
                [pscustomobject]@{ Managed = $true; Name = [IO.Path]::GetFileNameWithoutExtension($leaf); Refs = @($refs[$leaf]); Entry = ($leaf -eq 'Acme.App.dll') }
            }
            $r = Get-TcpkManagedHostPrograms -AsmPath (Join-Path $dir $asm) -Name ([IO.Path]::GetFileNameWithoutExtension($asm)) -EntryPoint $e
            "$($r.Known) $(@($r.Paths | ForEach-Object { [IO.Path]::GetFileName($_) }) -join ',')"
        }
        $got | Should -Be $Want
    }
    It 'a self-contained program: the runtime DLLs beside it do not cut the list short' {
        $sc = Join-Path $script:Work 'selfcontained'
        New-Item -ItemType Directory -Path $sc -Force | Out-Null
        foreach ($n in 'Acme.Core.dll', 'AcmeSvc.exe') { [IO.File]::WriteAllText((Join-Path $sc $n), 'x') }
        for ($i = 0; $i -lt 205; $i++) { [IO.File]::WriteAllText((Join-Path $sc ('System.Rt{0:D3}.dll' -f $i)), 'x') }
        $got = InModuleScope TCPK -Parameters @{ dir = $sc } {
            param($dir)
            Mock Get-TcpkManagedAsmInfo {
                $leaf = [IO.Path]::GetFileName($Path)
                $refs = @(); if ($leaf -eq 'AcmeSvc.exe') { $refs = @('Acme.Core', 'System.Runtime') }
                [pscustomobject]@{ Managed = $true; Name = [IO.Path]::GetFileNameWithoutExtension($leaf); Refs = $refs; Entry = ($leaf -eq 'AcmeSvc.exe') }
            }
            $r = Get-TcpkManagedHostPrograms -AsmPath (Join-Path $dir 'Acme.Core.dll') -Name 'Acme.Core'
            "$($r.Known) $(@($r.Paths | ForEach-Object { [IO.Path]::GetFileName($_) }) -join ',')"
        }
        $got | Should -Be 'True AcmeSvc.exe'
    }
}

Describe 'Test-TcpkReflectionLoading on a host' {
    BeforeEach { if (-not $script:FxReady) { Set-ItResult -Skipped -Because "fixtures not built: $($script:FxError)" } }

    It 'lists every load call at INFO and nothing above it off Windows' {
        $r = Invoke-Mlp -Data @{ Facts = $script:Plant } -Block {
            Mock Test-TcpkDllResolveOnWindows { $false }
            $f = @(Test-TcpkReflectionLoading -Path $script:TT.Fx)
            [pscustomobject]@{ F = $f; Asked = $script:TT.Asked.Count }
        }
        @($r.F | Where-Object { $_.RuleId -ne 'reflection.dynamic-load' }).Count | Should -Be 0
        @($r.F | Where-Object { $_.RuleId -eq 'reflection.dynamic-load' -and $_.Severity -eq 'INFO' }).Count | Should -Be 2
        $r.Asked | Should -Be 0
    }

    Context 'nobody runs it but the user who starts it, and the lookup was complete' {
        BeforeAll {
            $script:R = Invoke-Mlp -Data @{ Facts = $script:Plant } -Block {
                $f = @(Test-TcpkReflectionLoading -Path $script:TT.Fx)
                [pscustomobject]@{ F = $f; Asked = $script:TT.Asked.ToArray() }
            }
        }
        It '<Rule> <Subject>: <Want>' -ForEach @(
            @{ Rule = 'dllload.managed-path-plantable'; Subject = 'C:\ProgramData\Acme\Plugins\core.dll'; Want = 'MEDIUM Confirmed (IL)' }
            @{ Rule = 'dllload.plugin-dir-plantable'; Subject = 'C:\ProgramData\Acme\Addins'; Want = 'MEDIUM Confirmed (IL)' }
            @{ Rule = 'dllload.plugin-dir-plantable'; Subject = 'C:\AcmeCfg\Plugins'; Want = 'MEDIUM Confirmed (IL)' }
            # The listing and the load meet only through a delegate.
            @{ Rule = 'dllload.plugin-dir-plantable'; Subject = 'C:\AcmeLambda'; Want = 'MEDIUM Inferred' }
            # A check of the file before the load keeps it a lead.
            @{ Rule = 'dllload.managed-path-plantable'; Subject = 'C:\AcmeVerified\v.dll'; Want = 'MEDIUM Inferred' }
            # Two loads of one file: one finding, the stronger one.
            @{ Rule = 'dllload.managed-path-plantable'; Subject = 'C:\AcmeTwice\t.dll'; Want = 'MEDIUM Confirmed (IL)' }
            # Stock permissions of the root of a drive and of Windows\Temp, no privileged program.
            @{ Rule = 'dllload.plugin-dir-plantable'; Subject = 'C:\AcmeRoot\Plugins'; Want = '' }
            @{ Rule = 'dllload.temp-extract'; Subject = 'C:\Windows\Temp\acme_native.dll'; Want = '' }
            # In the tree: install-dir.user-writable reports the directory.
            @{ Rule = 'dllload.plugin-dir-plantable'; Subject = 'C:\Program Files\Acme\plugins'; Want = '' }
            # Native DLLs by full path belong to the P/Invoke checks.
            @{ Rule = 'dllload.managed-path-plantable'; Subject = 'C:\AcmeNative\n.dll'; Want = '' }
        ) {
            $hit = @(& $script:Pick $script:R.F $Rule $Subject)
            $hit.Count | Should -BeLessOrEqual 1
            "$(@($hit | ForEach-Object { "$($_.Severity) $($_.Confidence)" }))" | Should -Be $Want
        }
        It 'writes the plant and loader tokens' {
            $h = @(& $script:Pick $script:R.F 'dllload.plugin-dir-plantable' 'C:\ProgramData\Acme\Addins')[0]
            $h.Evidence | Should -Match '(^|; )item=dir; dir=accepts-files;'
            $h.Evidence | Should -Match 'plant-dir=C:\\ProgramData\\Acme\\Addins;'
            $h.Evidence | Should -Match 'loader-class=none-found;'
            $h.Evidence | Should -Not -Match 'boundary=true'
            "$($h.Dimension) $($h.AttributionBasis)" | Should -Be 'plugin-dir-plant established-code'
            $c = @(& $script:Pick $script:R.F 'dllload.plugin-dir-plantable' 'C:\AcmeCfg\Plugins')[0]
            $c.Evidence | Should -Match 'config-key=PluginDir=C:\\AcmeCfg\\Plugins'
        }
        It 'claims no load of the listed files in the title when the IL does not connect them' {
            $t = @(& $script:Pick $script:R.F 'dllload.plugin-dir-plantable' 'C:\AcmeLambda')[0].Title
            $t | Should -Not -Match 'loads every'
            $t | Should -Match 'lists in a method that also loads code'
            @(& $script:Pick $script:R.F 'dllload.plugin-dir-plantable' 'C:\ProgramData\Acme\Addins')[0].Title | Should -Match 'loads every \*\.dll from'
        }
        It 'grades replacing a file apart from creating one' {
            (@(& $script:Pick $script:R.F 'dllload.managed-path-plantable' 'C:\AcmeVerified\v.dll')[0]).Evidence | Should -Match '(^|; )item=file; file=replaceable;'
            (@(& $script:Pick $script:R.F 'dllload.managed-path-plantable' 'C:\ProgramData\Acme\Plugins\core.dll')[0]).Evidence | Should -Match '(^|; )item=file; file=missing;'
        }
        It 'asks nothing about a share, a profile, a relative path, a random name or the tree' {
            @($script:R.Asked | Where-Object { $_ -like '\\*' -or $_ -like '*plugins\rel.dll' -or $_ -like '*user.dll' -or $_ -like 'C:\Program Files\Acme\*' -or $_ -like '*AcmeOne*' }) | Should -BeNullOrEmpty
        }
        It 'names the share it did not open' {
            $u = @($script:R.F | Where-Object { $_.RuleId -eq 'dllload.managed-load-unread' })
            $u.Count | Should -Be 1
            "$($u[0].Severity) $($u[0].Confidence)" | Should -Be 'INFO Skipped'
            $u[0].Evidence | Should -Match '\\\\fileserver\\share\\acme\.dll \(a share or a URL, not opened\)'
        }
        It 'lists the calls at INFO with what each one resolves to' {
            $i = @($script:R.F | Where-Object { $_.RuleId -eq 'reflection.dynamic-load' -and $_.Subject -eq $script:Dll })[0]
            "$($i.Severity) $($i.Confidence)" | Should -Be 'INFO Inferred'
            $i.Evidence | Should -Match 'C:\\Program Files\\Acme\\plugins \(in-tree\)'
            $i.Evidence | Should -Match '-> C:\\ProgramData\\Acme\\Plugins\\core\.dll \(file a standard user can write\)'
        }
    }

    It 'a SYSTEM service: <Rule> <Subject> is <Want>' -ForEach @(
        @{ Rule = 'dllload.managed-path-plantable'; Subject = 'C:\ProgramData\Acme\Plugins\core.dll'; Want = 'HIGH Confirmed (IL) boundary' }
        @{ Rule = 'dllload.plugin-dir-plantable'; Subject = 'C:\AcmeRoot\Plugins'; Want = 'HIGH Confirmed (IL) boundary' }
        @{ Rule = 'dllload.temp-extract'; Subject = 'C:\Windows\Temp\acme_native.dll'; Want = 'HIGH Inferred' }
        @{ Rule = 'dllload.temp-extract'; Subject = 'C:\Windows\Temp\Costura'; Want = 'HIGH Inferred' }
        @{ Rule = 'dllload.managed-path-plantable'; Subject = 'C:\AcmeVerified\v.dll'; Want = 'HIGH Inferred' }
    ) {
        $f = Invoke-Mlp -Data @{ Facts = $script:Plant; Loader = 'system' } -Block { @(Test-TcpkReflectionLoading -Path $script:TT.Fx) }
        $hit = @(& $script:Pick $f $Rule $Subject)
        $t = "$(@($hit | ForEach-Object { "$($_.Severity) $($_.Confidence)" }))"
        if (@($hit | Where-Object { $_.Evidence -match 'boundary=true' }).Count) { $t += ' boundary' }
        $t | Should -Be $Want
        if ($Rule -eq 'dllload.temp-extract') {
            $hit[0].Description | Should -Match 'SystemTemp'
            # The random name and the per-user ones give none.
            @($f | Where-Object { $_.RuleId -eq 'dllload.temp-extract' }).Count | Should -Be 2
        }
    }

    It 'a SYSTEM service behind a lead: the text claims no privilege boundary' {
        $f = Invoke-Mlp -Data @{ Facts = $script:Plant; Loader = 'system' } -Block { @(Test-TcpkReflectionLoading -Path $script:TT.Fx) }
        $lead = @(& $script:Pick $f 'dllload.managed-path-plantable' 'C:\AcmeVerified\v.dll')[0]
        "$($lead.Severity) $($lead.Confidence)" | Should -Be 'HIGH Inferred'
        $lead.Description | Should -Not -Match 'crosses a privilege boundary'
        $lead.Description | Should -Match 'runs as LocalSystem'
        @(& $script:Pick $f 'dllload.managed-path-plantable' 'C:\ProgramData\Acme\Plugins\core.dll')[0].Description | Should -Match 'crosses a privilege boundary'
    }

    It 'an appSettings key whose values are not all in the file: <Case>' -ForEach @(
        @{ Case = 'file= adds values from another file'; Xml = '<?xml version="1.0"?><configuration><appSettings file="user.config"><add key="PluginDir" value="C:\AcmeCfg\Plugins"/></appSettings></configuration>'; Why = 'appSettings takes values from another file' }
        @{ Case = 'configSource= replaces the section'; Xml = '<?xml version="1.0"?><configuration><appSettings configSource="app.settings.config"/></configuration>'; Why = 'appSettings takes values from another file' }
        @{ Case = 'the file is not well-formed'; Xml = '<configuration><appSettings><add key="PluginDir" value="C:\AcmeCfg\Plugins"/></appSettings>'; Why = '' }
    ) {
        $cfg = Join-Path $script:Work ('cfg-' + [guid]::NewGuid().ToString('N') + '.exe.config')
        [IO.File]::WriteAllText($cfg, $Xml)
        $f = Invoke-Mlp -Data @{ Facts = $script:Plant; Loader = 'system'; CfgPath = $cfg } -Block {
            Mock Get-TcpkManagedConfigPath { $script:TT.Data.CfgPath }
            @(Test-TcpkReflectionLoading -Path $script:TT.Fx)
        }
        @(& $script:Pick $f 'dllload.plugin-dir-plantable' 'C:\AcmeCfg\Plugins') | Should -BeNullOrEmpty
        $u = @($f | Where-Object { $_.RuleId -eq 'dllload.managed-load-unread' })
        $u.Count | Should -Be 1
        $u[0].Evidence | Should -Match ('appSettings of ' + [regex]::Escape($cfg))
        if ($Why) { $u[0].Evidence | Should -Match $Why }
    }

    It 'without Mono.Cecil: says that no IL was read' {
        $f = Invoke-Mlp -Data @{ Facts = $script:Plant; Loader = 'system' } -Block {
            Mock Initialize-TcpkCecil { $false }
            @(Test-TcpkReflectionLoading -Path $script:TT.Fx)
        }
        @($f | Where-Object { $_.RuleId -like 'dllload.*' -and $_.RuleId -ne 'dllload.managed-load-unread' }) | Should -BeNullOrEmpty
        $u = @($f | Where-Object { $_.RuleId -eq 'dllload.managed-load-unread' })
        $u.Count | Should -Be 1
        "$($u[0].Severity) $($u[0].Confidence)" | Should -Be 'INFO Skipped'
        $u[0].Evidence | Should -Match 'Mono\.Cecil is not available'
    }

    It 'a temp load with no write in the IL does not say that the program writes the file' {
        $f = Invoke-Mlp -Data @{ Facts = @{ 'C:\Windows\Temp\acme_nowrite.dll' = 'missing' }; Loader = 'system' } -Block {
            $shape = New-TcpkIlShape 'combine' '' @((New-TcpkIlShape 'temp'), (New-TcpkIlShape 'literal' 'acme_nowrite.dll'))
            $site = [pscustomobject]@{ Kind = 'native'; Api = 'NativeLibrary.Load'; Key = ''; Type = 'T'; Method = 'M'; MethodKey = ''; Token = ''; Shape = $shape
                Text = (Format-TcpkIlShape $shape); Pattern = ''; Via = 'direct'; Verify = '' }
            $script:TT.Mls = [pscustomobject]@{ Ok = $true; Managed = $true; Error = ''; Name = 'Acme.Plugins'; EntryPoint = $false; Sites = @($site); Costura = @(); Capped = $false }
            Mock Get-TcpkManagedLoadSitesCached { $script:TT.Mls }
            @(Test-TcpkReflectionLoading -Path $script:TT.Dll)
        }
        $h = @(& $script:Pick $f 'dllload.temp-extract' 'C:\Windows\Temp\acme_nowrite.dll')
        "$($h.Count) $($h[0].Severity) $($h[0].Confidence)" | Should -Be '1 HIGH Inferred'
        $h[0].Description | Should -Not -Match 'the program writes it there first'
        $h[0].Description | Should -Match 'no write of that path was found in the IL'
    }

    It 'a temp load gives nothing when the user who starts the program runs it' {
        $f = Invoke-Mlp -Data @{ Facts = $script:Plant; Loader = 'none' } -Block { @(Test-TcpkReflectionLoading -Path $script:TT.Fx) }
        @($f | Where-Object { $_.RuleId -eq 'dllload.temp-extract' }) | Should -BeNullOrEmpty
    }

    It 'an incomplete lookup: <Subject> is <Want>' -ForEach @(
        @{ Subject = 'C:\ProgramData\Acme\Plugins\core.dll'; Want = 'HIGH Inferred incomplete' }
        @{ Subject = 'C:\AcmeRoot\Plugins'; Want = '' }
        @{ Subject = 'C:\Windows\Temp\acme_native.dll'; Want = '' }
    ) {
        $f = Invoke-Mlp -Data @{ Facts = $script:Plant; Loader = 'incomplete' } -Block { @(Test-TcpkReflectionLoading -Path $script:TT.Fx) }
        $hit = @($f | Where-Object { "$($_.Subject)" -eq $Subject -and $_.RuleId -like 'dllload.*' })
        $t = "$(@($hit | ForEach-Object { "$($_.Severity) $($_.Confidence)" }))"
        if (@($hit | Where-Object { $_.Evidence -match 'loader-lookup=incomplete' }).Count) { $t += ' incomplete' }
        $t | Should -Be $Want
    }

    It 'no program found: a lead with programs:unknown' {
        $f = Invoke-Mlp -Data @{ Facts = $script:Plant; Hosts = @() } -Block { @(Test-TcpkReflectionLoading -Path $script:TT.Fx) }
        $h = @(& $script:Pick $f 'dllload.managed-path-plantable' 'C:\ProgramData\Acme\Plugins\core.dll')
        "$($h[0].Severity) $($h[0].Confidence)" | Should -Be 'HIGH Inferred'
        $h[0].Evidence | Should -Match 'loader-host=[^;]*programs:unknown'
        $h[0].Evidence | Should -Match 'program=not-found'
    }

    It 'no program found and a SYSTEM registration of the DLL: a lead without boundary=true' {
        $f = Invoke-Mlp -Data @{ Facts = $script:Plant; Hosts = @(); Loader = 'system' } -Block { @(Test-TcpkReflectionLoading -Path $script:TT.Fx) }
        $h = @(& $script:Pick $f 'dllload.managed-path-plantable' 'C:\ProgramData\Acme\Plugins\core.dll')
        "$($h[0].Severity) $($h[0].Confidence)" | Should -Be 'HIGH Inferred'
        $h[0].Evidence | Should -Not -Match 'boundary=true'
    }

    It 'a path from a variable of the machine environment stays a lead' {
        $r = Invoke-Mlp -Data @{ Facts = @{ 'C:\AcmeHome\x.dll' = 'missing' } } -Block {
            Mock Get-TcpkMachineEnvironment { [pscustomobject]@{ Ok = $true; Key = 'x'; Vars = @([pscustomobject]@{ Name = 'ACME_HOME'; Value = 'C:\AcmeHome' }); Error = '' } }
            $shape = New-TcpkIlShape 'combine' '' @((New-TcpkIlShape 'env' 'ACME_HOME'), (New-TcpkIlShape 'literal' 'x.dll'))
            $site = [pscustomobject]@{ Kind = 'file'; Api = 'Assembly.LoadFrom'; Key = ''; Type = 'T'; Method = 'M'; MethodKey = ''; Token = ''; Shape = $shape
                Text = (Format-TcpkIlShape $shape); Pattern = ''; Via = 'direct'; Verify = '' }
            $run = Get-TcpkManagedRunners -AsmPath $script:TT.Dll -Info ([pscustomobject]@{ Name = 'Acme.Plugins'; EntryPoint = $false }) -Root 'C:\Program Files\Acme' -Loaders @{}
            $v = Get-TcpkManagedSiteVerdicts -Site $site -Runners $run -AsmPath $script:TT.Dll -Root 'C:\Program Files\Acme' -Facts @{} -Open (New-Object 'System.Collections.Generic.List[string]') -OnWindows
            @($v.Hits | ForEach-Object { "$($_.Path) $($_.Grade.Severity) $($_.Grade.Confidence)" })
        }
        $r | Should -Be @('C:\AcmeHome\x.dll MEDIUM Inferred')
    }

    It 'stops at the time budget and says so' {
        $f = Invoke-Mlp -Data @{ Facts = $script:Plant } -Block {
            # The PE walk has its own budget; here the time runs out after it.
            $script:TT.Pes = @(Get-TcpkPeFiles -Path $script:TT.Fx)
            Mock Get-TcpkPeFiles { $script:TT.Pes }
            Mock Test-TcpkCheckBudgetExpired { $true }
            @(Test-TcpkReflectionLoading -Path $script:TT.Fx)
        }
        @($f | ForEach-Object { $_.RuleId }) | Should -Be @('dllload.managed-load-unread')
        $f[0].Evidence | Should -Match 'time budget'
    }

    It 'a per-user service claims no boundary' {
        $f = Invoke-Mlp -Data @{ Facts = $script:Plant; Loader = 'per-user' } -Block { @(Test-TcpkReflectionLoading -Path $script:TT.Fx) }
        $h = @(& $script:Pick $f 'dllload.managed-path-plantable' 'C:\ProgramData\Acme\Plugins\core.dll')
        "$($h[0].Severity) $($h[0].Confidence)" | Should -Be 'MEDIUM Confirmed (IL)'
        @($f | Where-Object { $_.Evidence -match 'boundary=true' }) | Should -BeNullOrEmpty
    }

    It 'names permissions and IL it could not read' {
        $plant = @{} + $script:Plant
        $plant['C:\ProgramData\Acme\Plugins\core.dll'] = 'unread'
        $f = Invoke-Mlp -Data @{ Facts = $plant } -Block {
            # A drive that is not there for every session: not opened, and named.
            Mock Get-TcpkDllDirBar { if ("$Dir" -eq 'C:\AcmeTwice') { 'missing-drive' } elseif ("$Dir" -like '\\*') { 'network' } else { '' } }
            $script:TT.Real = ${function:Get-TcpkManagedLoadSitesCached}
            Mock Get-TcpkManagedLoadSitesCached {
                if ($Path -like '*Acme.Mef.dll') { return [pscustomobject]@{ Ok = $false; Managed = $true; Error = 'metadata not read: bad table'; Sites = @(); Costura = @() } }
                & $script:TT.Real -Path $Path
            }
            @(Test-TcpkReflectionLoading -Path $script:TT.Fx)
        }
        @(& $script:Pick $f 'dllload.managed-path-plantable' 'C:\ProgramData\Acme\Plugins\core.dll') | Should -BeNullOrEmpty
        @(& $script:Pick $f 'dllload.managed-path-plantable' 'C:\AcmeTwice\t.dll') | Should -BeNullOrEmpty
        $u = @($f | Where-Object { $_.RuleId -eq 'dllload.managed-load-unread' })[0]
        $u.Evidence | Should -Match 'C:\\AcmeTwice\\t\.dll \(missing-drive, not opened\)'
        $u.Evidence | Should -Match 'permissions of C:\\ProgramData\\Acme\\Plugins\\core\.dll'
        $u.Evidence | Should -Match 'IL of .*Acme\.Mef\.dll \(metadata not read: bad table\)'
        # The metadata names of the unread file are still listed.
        @($f | Where-Object { $_.RuleId -eq 'reflection.dynamic-load' -and $_.Evidence -like 'source=metadata-names*' }).Count | Should -Be 1
    }
}

Describe 'Confirm-TcpkCallsiteUsage on the inventory' {
    BeforeEach { if (-not $script:FxReady) { Set-ItResult -Skipped -Because "fixtures not built: $($script:FxError)" } }
    It 'raises no severity when input reaches a load call' {
        $f = InModuleScope TCPK -Parameters @{ p = $script:Dll } {
            param($p)
            New-TcpkFinding -Module 'static' -RuleId 'reflection.dynamic-load' -Severity 'INFO' -Confidence 'Inferred' -Title 't' -File $p -Evidence 'e' -Description 'd' -Fix 'f'
        }
        $out = @($f | Confirm-TcpkCallsiteUsage)
        $out[0].Description | Should -Match 'TCPK IL'
        $out[0].Severity | Should -Be 'INFO'
    }
    It 'does not call a list of P/Invoke loads false' {
        $nat = Join-Path $script:Work 'Acme.NativeOnly.dll'
        Add-Type -TypeDefinition 'using System; using System.IO; using System.Runtime.InteropServices; namespace TcpkFixture.MlpNative { public static class L { [DllImport("kernel32", CharSet = CharSet.Unicode)] static extern IntPtr LoadLibraryW(string p); public static void Go() { LoadLibraryW(Path.Combine(Path.GetTempPath(), "x.dll")); } } }' -OutputAssembly $nat -OutputType Library -IgnoreWarnings
        $f = InModuleScope TCPK -Parameters @{ p = $nat } {
            param($p)
            New-TcpkFinding -Module 'static' -RuleId 'reflection.dynamic-load' -Severity 'INFO' -Confidence 'Inferred' -Title 't' -File $p -Evidence 'source=il; calls=1' -Description 'd' -Fix 'f'
        }
        $out = @($f | Confirm-TcpkCallsiteUsage)
        "$($out[0].Severity) $($out[0].Confidence)" | Should -Be 'INFO Inferred'
        $out[0].Description | Should -Not -Match 'not actually invoked'
    }
}

Describe 'Stock Windows folders give no finding' -Skip:(-not $script:OnWin) {
    # Real ACLs of this host: the root of the system drive, Program Files, ProgramData, Windows\Temp,
    # System32 and the profile. Nobody but the user who starts the program runs it.
    It 'reports nothing above INFO' {
        if (-not $script:FxReady) { Set-ItResult -Skipped -Because "fixtures not built: $($script:FxError)"; return }
        $f = InModuleScope TCPK -Parameters @{ fx = $script:Fx; cfg = $script:Cfg } {
            param($fx, $cfg)
            Clear-TcpkCecilCache
            Mock Get-TcpkLoadPointRoot { 'C:\Program Files\Acme' }
            Mock Get-TcpkManagedHostPrograms { [pscustomobject]@{ Paths = @('C:\Program Files\Acme\AcmeSvc.exe'); Known = $true; Why = '' } }
            Mock Get-TcpkManagedConfigPath { $cfg }
            Mock Get-TcpkImporterLoaderContext { New-TcpkLoaderSummary -Contexts @() -HostToken 'services:evaluated,tasks:evaluated,service-dlls:evaluated,com:evaluated' }
            @(Test-TcpkReflectionLoading -Path $fx)
        }
        @($f | Where-Object { $_.RuleId -like 'dllload.*' -and $_.Severity -ne 'INFO' } | ForEach-Object { "$($_.RuleId) $($_.Subject)" }) | Should -BeNullOrEmpty
    }
}
