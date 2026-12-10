# Shared DLL plantability resolver.
#
# Every check that asks "can a lower-privileged user get their own file loaded under this
# imported module name?" calls Resolve-TcpkDllPlantability instead of keeping its own allowlist,
# API set regex, KnownDLLs read and System32 probe. Two checks given the same importer and name
# therefore get the same verdict.
#
# LOADER MODEL (desktop application, safe DLL search mode on). The documented search
# order for a module requested by base name is:
#    1 DLL redirection (.local)        2 API sets                3 SxS manifest redirection
#    4 already-loaded module list      5 KnownDLLs               6 package dependency graph
#    7 the folder the application      8 System32                9 16-bit system folder
#      loaded from                    10 Windows folder         11 current folder   12 PATH
# With safe DLL search mode off the current folder comes right after step 7. Whether this host has
# it off, and who sets the current folder, is read in _CwdSearch.ps1; the verdicts do not depend on it.
# A program of an MSIX package has no step 9 to 12: the folders of the package are searched at step 6,
# then the folder of the program and System32 (_PackageContext.ps1). For the static imports of a
# Node.js addon or a Python extension module the folder of the module takes the place of step 7 or
# comes before it (_AddonSearch.ps1).
# A full path is searched only at that path. The resolver maps that order onto verdicts:
#    not-plantable  the name is satisfied before any directory a plant could land in
#    host-resolved  the name never reaches a directory search at all (API set, SxS, host hook)
#    app-dir-lead   a copy in the application or importer directory is what the loader takes
#    phantom-lead   the name resolves nowhere, so the search runs on to the current folder and PATH
#    skip           nothing to resolve (blank or invalid name, kernel-mode importer)
#
# DECISION ORDER (first match wins):
#    1 blank name                                              -> skip
#    2 path-qualified name (\ or / or a drive)                 -> app-dir-lead when that directory
#      is writable (evaluated and writable), else not-plantable. KnownDLL status does not
#      protect an explicit path.
#    3 api- / ext- prefix                                      -> host-resolved
#    4 kernel-mode importer                                    -> skip
#    5 delay import of exactly node.exe from a .node importer, and python3XY.dll (the running
#      interpreter) imported by a .pyd                         -> host-resolved
#    6 managed with DefaultDllImportSearchPaths present: System32 without AssemblyDirectory
#      -> not-plantable; ApplicationDirectory or SafeDirectories -> app-dir-lead, except a
#      KnownDLL name, which falls through to step 7 (KnownDLLs resolve before the application
#      folder with or without LOAD_LIBRARY_SEARCH_* flags)
#   6b managed, shipped in a native asset folder of the application's deps.json
#      (_NativeAssets.ps1), not a KnownDLL                      -> app-dir-lead (native-asset)
#    7 KnownDLL on the scan host                               -> not-plantable
#    8 importer manifest declares a dependentAssembly supplying the name -> host-resolved
#   8b that assembly is a private one shipped with the application (_SxsManifest.ps1)
#      -> host-resolved (sxs-private) when the file is in the assembly folder, with LoadDir and
#      Writable for that folder; phantom-lead (sxs-private-missing) when the assembly manifest
#      lists the file and it is not there
#    9 shipped in the importer directory, the application directory, a searched folder of the package
#      or, for a .pyd, the folder of its python3XY.dll         -> app-dir-lead
#   10 present in System32 / SysWOW64 on the scan host          -> app-dir-lead
#   11 otherwise                                                -> phantom-lead
#   A name with characters that cannot appear in a Windows file name returns skip before step 2.
#
# WHAT IS DOCUMENTED AND WHAT IS NOT.
#   Documented: the search order above; KnownDLLs are taken ahead of the application folder
#     also when LOAD_LIBRARY_SEARCH_* flags are in use; full-path loads search only that path; names starting
#     with api- or ext- are routed to the API set runtime and a contract name does not name a
#     file; optional header Subsystem is at +68 and value 1 covers both device drivers and
#     native user-mode processes; the DefaultDllImportSearchPaths flag values and that the
#     attribute on the method wins over the one on the assembly; System32 (0x800) without
#     AssemblyDirectory (0x2) makes the runtime load with LOAD_LIBRARY_SEARCH_SYSTEM32;
#     process images take their activation context from RT_MANIFEST id 1 and DLLs use id 2 for
#     static imports; an external <exe>.manifest is ignored when the image embeds one (Windows
#     Server 2003 and later); the VC90 side-by-side assembly to DLL name table; the node-gyp
#     delay-load hook returns the host process module for node.exe; /DEPENDENTLOADFLAG sets
#     the LOAD_LIBRARY_SEARCH_* flags used for an image's static imports, any of them leaves the
#     current folder and PATH out, and DEFAULT_DIRS (0x1000) stands for APPLICATION_DIR, USER_DIRS
#     and SYSTEM32 together; the search order of packaged applications; LOAD_WITH_ALTERED_SEARCH_PATH
#     puts the folder of the DLL in the place of the application folder; the private assembly probe
#     sequence under the application directory;
#     the .NET runtime probes the NATIVE_DLL_SEARCH_DIRECTORIES the host builds from deps.json.
#   Partly documented: ApplicationDirectory (0x200) and SafeDirectories (0x1000) include the
#     application directory and exclude the current folder and PATH; kernel-mode imports are
#     bound by the kernel image loader against loaded modules and the importer directory, never
#     the user-mode order (kernel source of an older release, not current documentation).
#   Not documented, observed by others: the KnownDLLs list itself (the platform names the
#     registry key and does not publish its contents); that \KnownDlls holds the static-import
#     closure of the registry list; that ntdll.dll is mapped into every process before user-mode
#     loader code runs; that comctl32 v6 is only reachable through its SxS assembly.
#   Not verified: whether the DependentLoadFlags of an EXE govern the EXE's own static imports
#     (assumed here; the verdict is kept and only its reach changes); whether flag 0x100 in them
#     means the folder of the importing image (assumed); that the DependentLoadFlags of a .node or
#     .pyd win over the flags the runtime loads it with (assumed); that a name a private assembly manifest
#     lists is not searched for elsewhere when the file is missing; whether a CoreCLR full-path probe of the assembly directory loads a planted
#     copy of a KnownDLL name; whether an unmapped api-/ext- contract is searched on disk on
#     Windows 10/11; the VC80 assembly to DLL names (taken by analogy with the VC90 table).
#
# DOCUMENTED LIMITS.
#   A. The KnownDLL set is the SCAN HOST's set (live \KnownDlls, then the registry key, then a
#      static fallback list), not the target's. It is used to suppress, and ReasonText says
#      "KnownDLL on the scan host" so nobody reads it as a fact about the target. A managed
#      P/Invoke of a KnownDLL name is treated like a native one (not-plantable). The runtime
#      probes the assembly directory by full path before the bare-name load, and whether a
#      planted KnownDLL name is mapped there is the unverified case above; it is not reported,
#      because reporting it would rest only on that unverified fact and would put a lead on
#      every managed application that P/Invokes kernel32.
#   B. KnownDLL names stay not-plantable and SxS-declared names stay host-resolved even when the
#      importer directory is writable. A writable application directory lets an attacker drop
#      a redirection manifest or an <exe>.local folder that overrides both, but that directory
#      is already its own finding (install-dir and ACL checks), and once it holds the attacker
#      can replace the application's own binaries. Per-import findings for kernel32 and the
#      like would add noise and no information.
#      The same holds for the folder of a private assembly that ships the file: LoadDir and
#      Writable name it, the verdict stays host-resolved.
#   C. An api- or ext- contract name is host-resolved unconditionally (step 3); no schema or
#      target-OS check is made. On an older target (Windows 7 / 8 / 8.1) a contract that the
#      target does not map is searched on disk, so a planted file of that name can load there
#      (CWE-427). This is an accepted false negative: a modern binary imports many mapped, inert
#      contracts, so reporting every api- / ext- name would bury real leads, and whether an
#      unmapped contract loads from disk is a dynamic question the static pass cannot settle.
#   D. A path-qualified name (step 2) is modelled as a fixed location: a writable directory makes
#      it an app-dir-lead, otherwise not-plantable. A relative path with a separator (for example
#      lib\foo.dll) is in truth appended to every search token, so it also reaches the current
#      directory and PATH; the resolver does not surface that further reach. No consumer imports a
#      path-qualified name (native import tables carry none, and the P/Invoke checks drop every
#      path-qualified module before the resolver), so this has no observable effect today.
#   E. A DLL that ships in the folder of the program counts as found for a .node too, although its
#      search skips that folder: the program has usually loaded it already.
#   Writability counts only low-privileged SIDs (Get-TcpkPlantGrants). The scanning account and
#   the directory owner are not counted. Off Windows, or when the ACL cannot be read, it is
#   "not evaluated", never "not writable". The same holds for a directory on a share, which is not
#   opened, for one on a drive that does not exist, and for a copy of the application that was
#   unpacked for the scan: its permissions are those of the copy (Get-TcpkDllDirBar).
#   Managed importers are assumed to run in a 64-bit process (AnyCPU on a 64-bit OS) unless the
#   caller passes -Bitness; the CLR header bitness flags are not read here.
#
# CACHES. The KnownDLL set and the System32 probe describe the scan host and are kept for the
# module's lifetime. Directory listings, ACL results, manifest dependencies, native asset folders,
# package manifests and the search functions an image imports describe the target and are dropped by
# Clear-TcpkDllResolveCache, which the DLL-planting cmdlets call at
# their start and Invoke-TcpkAudit calls beside Clear-TcpkCecilCache. The resolver writes no
# files.

$script:TcpkKnownDllCache     = @{}
$script:TcpkSysDirProbeCache  = @{}
$script:TcpkDllAclCache       = @{}
$script:TcpkManifestDepsCache = @{}
$script:TcpkDirNamesCache     = @{}

# Static fallback KnownDLL set, used when neither \KnownDlls nor the registry key can be read
# (always the case off Windows, so tests are deterministic). Registry values from one published
# Windows 10 x64 listing (build not stated by its source); no source for the exact Windows 11
# list was found. ntdll.dll is not a registry value but is in \KnownDlls and is mapped into
# every process first. kernelbase.dll and wow64*.dll are in the observed \KnownDlls closure.
# No other closure name is added.
$script:TcpkKnownDllFallback = @(
    'advapi32.dll', 'clbcatq.dll', 'combase.dll', 'comdlg32.dll', 'coml2.dll', 'difxapi.dll',
    'gdi32.dll', 'gdiplus.dll', 'imagehlp.dll', 'imm32.dll', 'kernel32.dll', 'msctf.dll',
    'msvcrt.dll', 'normaliz.dll', 'nsi.dll', 'ole32.dll', 'oleaut32.dll', 'psapi.dll',
    'rpcrt4.dll', 'sechost.dll', 'setupapi.dll', 'shcore.dll', 'shell32.dll', 'shlwapi.dll',
    'user32.dll', 'wldap32.dll', 'ws2_32.dll',
    'wow64.dll', 'wow64cpu.dll', 'wow64win.dll',
    'ntdll.dll', 'kernelbase.dll'
)

# Side-by-side assembly name (lower case) -> the DLL names that assembly supplies. A manifest
# dependentAssembly naming one of these redirects the DLL names at the SxS step, ahead of the
# application directory. VC90 rows follow the published VC90 table. VC80 rows are by analogy
# with it and not verified against a published VC80 table. Common-Controls and GdiPlus are the
# assemblies that carry comctl32 v6 and gdiplus.
$script:TcpkSxsAssemblyDlls = @{
    'microsoft.vc90.crt'                = @('msvcr90.dll', 'msvcp90.dll', 'msvcm90.dll')
    'microsoft.vc90.debugcrt'           = @('msvcr90d.dll', 'msvcp90d.dll', 'msvcm90d.dll')
    'microsoft.vc90.mfc'                = @('mfc90.dll', 'mfcm90.dll', 'mfc90u.dll', 'mfcm90u.dll')
    'microsoft.vc90.debugmfc'           = @('mfc90d.dll', 'mfcm90d.dll', 'mfc90ud.dll', 'mfcm90ud.dll')
    'microsoft.vc90.mfcloc'             = @('mfc90chs.dll', 'mfc90cht.dll', 'mfc90deu.dll', 'mfc90enu.dll', 'mfc90esp.dll',
                                            'mfc90fra.dll', 'mfc90ita.dll', 'mfc90jpn.dll', 'mfc90kor.dll')
    'microsoft.vc90.atl'                = @('atl90.dll')
    'microsoft.vc90.openmp'             = @('vcomp.dll')
    'microsoft.vc90.debugopenmp'        = @('vcompd.dll')
    'microsoft.vc80.crt'                = @('msvcr80.dll', 'msvcp80.dll', 'msvcm80.dll')
    'microsoft.vc80.mfc'                = @('mfc80.dll', 'mfc80u.dll', 'mfcm80.dll', 'mfcm80u.dll')
    'microsoft.vc80.atl'                = @('atl80.dll')
    'microsoft.vc80.openmp'             = @('vcomp.dll')
    'microsoft.windows.common-controls' = @('comctl32.dll')
    'microsoft.windows.gdiplus'         = @('gdiplus.dll')
}

# Imports that mark a kernel-mode image (plus any *.sys name).
$script:TcpkKernelModuleNames = @('ntoskrnl.exe', 'hal.dll')

# Extensions of a process image (activation context from RT_MANIFEST id 1).
$script:TcpkProcessImageExts = @('.exe', '.scr', '.com')

# Characters that cannot appear in a Windows file name, checked independently of the host so
# the verdict does not depend on which OS runs the scan. ':' is handled separately (drive).
$script:TcpkWinBadNameChars = [char[]]@('"', '<', '>', '|', '*', '?')

$script:TcpkNotWritableText = 'not writable by Everyone / Authenticated Users / Users / INTERACTIVE'

function New-TcpkDllNameSet {
    return ,(New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase))
}

# The live-OS gate. One function so tests can mock it and exercise the Windows branches.
function Test-TcpkDllResolveOnWindows {
    return ($env:OS -eq 'Windows_NT')
}

function Test-TcpkDllResolveOs64 {
    try { return [Environment]::Is64BitOperatingSystem } catch { return $true }
}

# Forget the target-dependent caches (directory listings, ACL results, manifest dependencies).
# -IncludeHostConstant also drops the scan-host KnownDLL set and System32 probe results.
function Clear-TcpkDllResolveCache {
    [CmdletBinding()]
    param([switch]$IncludeHostConstant)
    $script:TcpkDllAclCache       = @{}
    $script:TcpkManifestDepsCache = @{}
    $script:TcpkDirNamesCache     = @{}
    $script:TcpkManifestTextCache = @{}    # _SxsManifest.ps1
    $script:TcpkSxsPrivateCache   = @{}    # _SxsManifest.ps1
    $script:TcpkNativeAssetCache  = @{}    # _NativeAssets.ps1
    $script:TcpkSearchControlCache = @{}   # _NativeSearchControls.ps1
    $script:TcpkPackageContextCache = @{}  # _PackageContext.ps1
    $script:TcpkPythonDirCache    = @{}    # _AddonSearch.ps1
    # Loader context per root (_DllLoader.ps1) depends on the target tree too. The service and
    # task index is host state with its own lifetime and is not dropped here.
    Clear-TcpkLoaderContextCache
    if ($IncludeHostConstant) {
        $script:TcpkKnownDllCache    = @{}
        $script:TcpkSysDirProbeCache = @{}
        $script:TcpkMachinePathPlantCache = $null
        $script:TcpkPathHolderCache = @{}
        $script:TcpkPathBarCache = @{}
    }
}

# True for an API set contract name: api- or ext- prefix, ordinal, case-insensitive.
function Test-TcpkIsApiSetName {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    $n = $Name.Trim()
    return ($n.StartsWith('api-', [System.StringComparison]::OrdinalIgnoreCase) -or
            $n.StartsWith('ext-', [System.StringComparison]::OrdinalIgnoreCase))
}

# True when a Read-TcpkPe object describes a kernel-mode image: Subsystem 1 (native) AND it
# imports ntoskrnl.exe, hal.dll or any *.sys AND it does not import ntdll.dll. Subsystem 1 with
# ntdll.dll is a native user-mode program, which uses the ntdll loader and the user-mode order.
function Test-TcpkIsKernelImage {
    [CmdletBinding()]
    param([AllowNull()]$Info)
    if ($null -eq $Info) { return $false }
    $p = $Info.PSObject.Properties['Subsystem']
    if (-not $p -or $null -eq $p.Value) { return $false }
    $sub = 0
    try { $sub = [int]$p.Value } catch { return $false }
    if ($sub -ne 1) { return $false }
    $names = New-Object 'System.Collections.Generic.List[string]'
    foreach ($prop in 'Imports', 'DelayImports') {
        $ip = $Info.PSObject.Properties[$prop]
        if ($ip -and $null -ne $ip.Value) { foreach ($n in @($ip.Value)) { if ($n) { $names.Add("$n".Trim().ToLowerInvariant()) } } }
    }
    if ($names.Contains('ntdll.dll')) { return $false }
    foreach ($n in $names) {
        if ($script:TcpkKernelModuleNames -contains $n) { return $true }
        if ($n.EndsWith('.sys', [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

# Section names in a kernel object directory (\KnownDlls, \KnownDlls32), lower case. Empty on
# any failure. Uses the ALPC enumerator in Test-TcpkMailslotsAlpc.ps1 (resolved at call time).
function Get-TcpkKnownDllObjectNames {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Directory)
    $out = New-Object 'System.Collections.Generic.List[string]'
    try {
        Add-TcpkAlpcType
        $t = 'TcpkAlpc' -as [type]
        if (-not $t) { return ,$out.ToArray() }
        foreach ($row in $t::Enumerate($Directory, 4096)) {
            if ($null -eq $row -or $row.Length -lt 2) { continue }
            if ("$($row[1])" -ne 'Section') { continue }
            $n = "$($row[0])".Trim()
            if ($n -and $n.Contains('.')) { $out.Add($n.ToLowerInvariant()) }
        }
    } catch {
        Write-Verbose "Get-TcpkKnownDllObjectNames: $Directory not enumerated ($($_.Exception.Message))"
    }
    return ,$out.ToArray()
}

# File names listed under the KnownDLLs registry key, lower case. Empty on any failure. The
# DllDirectory / DllDirectory32 values are folders, not names, and are skipped.
function Get-TcpkKnownDllRegistryNames {
    [CmdletBinding()]
    param()
    $out = New-Object 'System.Collections.Generic.List[string]'
    try {
        $kd = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs' -ErrorAction Stop
        foreach ($n in $kd.GetValueNames()) {
            if ("$n".StartsWith('DllDirectory', [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            $v = "$($kd.GetValue($n))".Trim()
            if ($v) { $out.Add($v.ToLowerInvariant()) }
        }
    } catch {
        Write-Verbose "Get-TcpkKnownDllRegistryNames: KnownDLLs key unreadable ($($_.Exception.Message))"
    }
    return ,$out.ToArray()
}

# The scan host's KnownDLL set for an importer bitness.
# Returns [pscustomobject]@{ Set = HashSet[string] (OrdinalIgnoreCase); Source } where Source is
# 'live-knowndlls' | 'registry' | 'static-fallback'. A 32-bit importer on a 64-bit OS reads
# \KnownDlls32. Memoized per bitness for the module's lifetime.
function Get-TcpkKnownDllSet {
    [CmdletBinding()]
    param([ValidateSet('64', '32')][string]$Bitness = '64')

    if ($script:TcpkKnownDllCache.ContainsKey($Bitness)) { return $script:TcpkKnownDllCache[$Bitness] }

    $set = New-TcpkDllNameSet
    $source = ''
    if (Test-TcpkDllResolveOnWindows) {
        $dir = '\KnownDlls'
        if ($Bitness -eq '32' -and (Test-TcpkDllResolveOs64)) { $dir = '\KnownDlls32' }
        $live = Get-TcpkKnownDllObjectNames -Directory $dir
        $live = @($live | Where-Object { $_ })
        if ($live.Count) {
            foreach ($n in $live) { [void]$set.Add($n) }
            $source = 'live-knowndlls'
        } else {
            $reg = Get-TcpkKnownDllRegistryNames
            $reg = @($reg | Where-Object { $_ })
            if ($reg.Count) {
                foreach ($n in $reg) { [void]$set.Add($n) }
                [void]$set.Add('ntdll.dll')
                [void]$set.Add('kernelbase.dll')
                $source = 'registry'
            }
        }
    }
    if (-not $source) {
        foreach ($n in $script:TcpkKnownDllFallback) { [void]$set.Add($n) }
        $source = 'static-fallback'
    }
    $r = [pscustomobject]@{ Set = $set; Source = $source }
    $script:TcpkKnownDllCache[$Bitness] = $r
    return $r
}

# Is $Stem present in a system directory the loader searches before the current directory
# and PATH, for this bitness on the scan host?
# $true / $false, or $null when the probe is impossible (off Windows, no SystemRoot).
# 64-bit importer -> System32 (Sysnative from a 32-bit process); 32-bit importer on a 64-bit
# OS -> SysWOW64. Then the 16-bit System directory and the Windows directory, which come next
# in the standard search order and are not redirected. A name found in any of them stops the
# search there, so it is not a phantom. Memoized per name per bitness.
function Test-TcpkDllInSystemDirs {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Stem,
        [ValidateSet('64', '32')][string]$Bitness = '64'
    )
    if (-not (Test-TcpkDllResolveOnWindows)) { return $null }
    $key = "$Bitness|$($Stem.ToLowerInvariant())"
    if ($script:TcpkSysDirProbeCache.ContainsKey($key)) { return $script:TcpkSysDirProbeCache[$key] }
    $root = $env:SystemRoot
    if (-not $root) { return $null }
    $os64 = Test-TcpkDllResolveOs64
    $sub = 'System32'
    if ($Bitness -eq '32' -and $os64) {
        $sub = 'SysWOW64'
    } elseif ($os64 -and -not [Environment]::Is64BitProcess) {
        $sub = 'Sysnative'
    }
    $found = $false
    try {
        $p = [System.IO.Path]::Combine([System.IO.Path]::Combine($root, $sub), $Stem)
        $found = [System.IO.File]::Exists($p)
        if (-not $found) { $found = [System.IO.File]::Exists([System.IO.Path]::Combine([System.IO.Path]::Combine($root, 'System'), $Stem)) }
        if (-not $found) { $found = [System.IO.File]::Exists([System.IO.Path]::Combine($root, $Stem)) }
    } catch { return $null }
    $script:TcpkSysDirProbeCache[$key] = $found
    return $found
}

# Why the permissions of a directory are not read, '' when they can be:
#   network        a share, a mapped drive or a URL. Classified by its text and the drive table, so
#                  nothing on the network is touched
#   missing-drive  the drive letter does not exist in this session
#   copy           the target was unpacked for the scan (an .msi, .zip or .msix given to the audit),
#                  or is a package that is not the installed one
function Get-TcpkDllDirBar {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Dir)
    if ([string]::IsNullOrWhiteSpace($Dir)) { return '' }
    $loc = Get-TcpkPathLocality -Path $Dir
    if ($loc.IsNetwork) { return 'network' }
    if ($loc.Class -eq 'missing-drive') { return 'missing-drive' }
    $key = ConvertTo-TcpkLoaderKey $Dir
    $work = ConvertTo-TcpkLoaderKey (Get-TcpkWorkDir -Kind 'extract' -NoCreate)
    if ($key -and $work -and ($key -eq $work -or $key.StartsWith("$work\"))) { return 'copy' }
    $pkg = Get-TcpkPackageContext -Dir $Dir
    if ($pkg -and -not $pkg.Installed) { return 'copy' }
    return ''
}

# Can a low-privileged principal create a file in $Dir?
# Returns [pscustomobject]@{ Writable=[bool]; By=[string]; Evaluated=[bool]; Why=[string] }. Why is
# the Get-TcpkDllDirBar reason when that is what kept the directory from being read.
# SID-based through Get-TcpkPlantGrants (Everyone, Authenticated Users, Users, INTERACTIVE and
# the other low-privileged SIDs it knows); the scanning account and the owner are not counted.
# Evaluated=$false off Windows, for an empty or invalid path, for a directory Get-TcpkDllDirBar keeps
# from being read, and on any ACL read failure.
# Memoized per directory until Clear-TcpkDllResolveCache.
function Get-TcpkDllLoadDirWritable {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Dir)

    $notEval = [pscustomobject]@{ Writable = $false; By = ''; Evaluated = $false; Why = '' }
    if ([string]::IsNullOrWhiteSpace($Dir)) { return $notEval }
    if (-not (Test-TcpkDllResolveOnWindows)) { return $notEval }
    if ($Dir.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -ge 0) { return $notEval }

    $key = $Dir.TrimEnd('\', '/').ToLowerInvariant()
    if ($script:TcpkDllAclCache.ContainsKey($key)) { return $script:TcpkDllAclCache[$key] }

    $r = $notEval
    $bar = Get-TcpkDllDirBar -Dir $Dir
    if ($bar) {
        Write-Verbose "DLL load directory ${Dir}: permissions not read ($bar)"
        $r.Why = $bar
        $script:TcpkDllAclCache[$key] = $r
        return $r
    }
    try {
        $probe = [System.IO.Path]::Combine($Dir, 'tcpk-plant-probe.dll')
        $g = Get-TcpkPlantGrants -Path $probe
        if ($g -and $g.Ok) {
            $grants = @($g.Grants | Where-Object { $_ })
            $r = [pscustomobject]@{
                Writable  = ($grants.Count -gt 0)
                By        = ($grants -join '; ')
                Evaluated = $true
                Why       = ''
            }
        }
    } catch {
        $r = $notEval
    }
    $script:TcpkDllAclCache[$key] = $r
    return $r
}

# File names in one directory (not recursive), lower case, with a ClickOnce .deploy suffix
# also unwrapped (app.dll.deploy adds app.dll). Empty set on any failure. Cached per directory.
function Get-TcpkDllDirNameSet {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Dir)
    $set = New-TcpkDllNameSet
    if ([string]::IsNullOrWhiteSpace($Dir)) { return ,$set }
    $key = $Dir.TrimEnd('\', '/').ToLowerInvariant()
    if ($script:TcpkDirNamesCache.ContainsKey($key)) { return ,$script:TcpkDirNamesCache[$key] }
    try {
        if ($Dir.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -lt 0 -and [System.IO.Directory]::Exists($Dir)) {
            $n = 0
            foreach ($f in [System.IO.Directory]::EnumerateFiles($Dir)) {
                $n++
                if ($n -gt 50000) { break }
                $leaf = [System.IO.Path]::GetFileName($f)
                if (-not $leaf) { continue }
                [void]$set.Add($leaf)
                if ($leaf.Length -gt 7 -and $leaf.EndsWith('.deploy', [System.StringComparison]::OrdinalIgnoreCase)) {
                    [void]$set.Add($leaf.Substring(0, $leaf.Length - 7))
                }
            }
        }
    } catch {
        Write-Verbose "Get-TcpkDllDirNameSet: $Dir not listed ($($_.Exception.Message))"
    }
    $script:TcpkDirNamesCache[$key] = $set
    return ,$set
}

# Names shipped where the loader looks first: the importer's own directory plus the
# application (exe) directory when given. Not tree-wide. Returns HashSet[string].
function Get-TcpkDllShippedNames {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$ImporterPath,
        [AllowEmptyString()][AllowNull()][string]$AppDir
    )
    $set = New-TcpkDllNameSet
    $impDir = Get-TcpkDllParentDir -Path $ImporterPath
    foreach ($d in @($impDir, $AppDir)) {
        if ([string]::IsNullOrWhiteSpace($d)) { continue }
        foreach ($n in (Get-TcpkDllDirNameSet -Dir $d)) { [void]$set.Add($n) }
    }
    return ,$set
}

function Get-TcpkDllParentDir {
    param([AllowEmptyString()][AllowNull()][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    try {
        if ($Path.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -ge 0) { return '' }
        $d = [System.IO.Path]::GetDirectoryName($Path)
        if ($d) { return $d }
    } catch { }
    return ''
}

# dependentAssembly names (assemblyIdentity name attribute) declared in one manifest text.
# Parsed as XML with DTDs ignored and no resolver; falls back to a bounded regex when the text
# is not well-formed (embedded manifests can carry padding after the root element).
function Get-TcpkManifestDependentNames {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Text)
    $out = New-Object 'System.Collections.Generic.List[string]'
    if ([string]::IsNullOrWhiteSpace($Text)) { return ,$out.ToArray() }
    $doc = ConvertTo-TcpkManifestXml -Text $Text
    if ($null -ne $doc) {
        foreach ($n in $doc.SelectNodes("//*[local-name()='dependentAssembly']/*[local-name()='assemblyIdentity']")) {
            $a = "$($n.GetAttribute('name'))".Trim()
            if ($a) { $out.Add($a) }
        }
    } else {
        try {
            $blocks = [regex]::Matches($Text, '(?is)<(?:[\w.-]+:)?dependentAssembly\b.{0,4096}?</(?:[\w.-]+:)?dependentAssembly\s*>')
            foreach ($b in $blocks) {
                $m = [regex]::Match($b.Value, '(?is)<(?:[\w.-]+:)?assemblyIdentity\b[^>]{0,2048}?\bname\s*=\s*["'']([^"'']{1,256})["'']')
                if ($m.Success) { $out.Add($m.Groups[1].Value.Trim()) }
            }
        } catch { }
    }
    return ,$out.ToArray()
}

# DLL names the importer's manifest supplies through side-by-side dependencies. Returns
# HashSet[string] (empty when there is no manifest or no mapped dependency).
# The manifest is the one Get-TcpkImporterManifestText reads (a DLL's static imports use
# RT_MANIFEST id 2; an external manifest does not apply to it).
# Assembly names map to DLL names through $script:TcpkSxsAssemblyDlls. Private assemblies are in
# Get-TcpkSxsPrivateAssemblyMap. Cached per path.
function Get-TcpkPeManifestDeps {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Path)
    $set = New-TcpkDllNameSet
    if ([string]::IsNullOrWhiteSpace($Path)) { return ,$set }
    $key = $Path.ToLowerInvariant()
    if ($script:TcpkManifestDepsCache.ContainsKey($key)) { return ,$script:TcpkManifestDepsCache[$key] }

    foreach ($asmName in (Get-TcpkManifestDependentNames -Text (Get-TcpkImporterManifestText -Path $Path))) {
        $k = $asmName.ToLowerInvariant()
        if ($script:TcpkSxsAssemblyDlls.ContainsKey($k)) {
            foreach ($d in $script:TcpkSxsAssemblyDlls[$k]) { [void]$set.Add($d) }
        }
    }
    $script:TcpkManifestDepsCache[$key] = $set
    return ,$set
}

# Canonical module stem: lower case, base name only, '.dll' appended when the name has no
# extension (the loader appends .DLL to a name without one), trailing dots removed (a trailing
# dot is how a caller suppresses that append).
function ConvertTo-TcpkDllStem {
    param([AllowEmptyString()][AllowNull()][string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return '' }
    $n = $Name.Trim()
    $cut = [Math]::Max($n.LastIndexOf('\'), $n.LastIndexOf('/'))
    if ($cut -ge 0) { $n = $n.Substring($cut + 1) }
    if ($n.Length -ge 2 -and $n[1] -eq ':') { $n = $n.Substring(2) }
    if (-not $n) { return '' }
    if ($n.EndsWith('.')) {
        $n = $n.TrimEnd('.')
    } elseif ($n.IndexOf('.') -lt 0) {
        $n = "$n.dll"
    }
    return $n.ToLowerInvariant()
}

# Text for a Get-TcpkDllLoadDirWritable result.
function Format-TcpkDllWritable {
    param($W)
    if ($null -eq $W -or -not $W.Evaluated) { return 'writability not evaluated (writable=not-evaluated)' }
    if ($W.Writable) { return "writable by $($W.By)" }
    return $script:TcpkNotWritableText
}

# What an image's DependentLoadFlags do to the search for its static imports.
#   Flags        the LOAD_LIBRARY_SEARCH_* bits (0x100 to 0x1000), other bits dropped
#   Restricted   one of them is set: the current directory and PATH are not searched
#   AppDir       the application directory is searched (APPLICATION_DIR 0x200, DEFAULT_DIRS 0x1000)
#   ImporterDir  the importer's own folder is searched (DLL_LOAD_DIR 0x100)
#   NoPlantDir   Restricted and neither of the two is searched
#   System32Only 0x800 without either of the two. USER_DIRS (0x400) may be set too: directories the
#                process adds with AddDllDirectory or SetDllDirectory, not known here
#   Places       the searched places as text
#   Tokens       Evidence tokens, empty when Restricted is false. System32Only is always written as
#                dependent-load-flags=0x800, the value consumers test for
#   Asks, Limit  who sets the flags, as the start of a sentence
# -Runtime 'Python 3.11': the flags are those the runtime loads the importer with (_AddonSearch.ps1),
# not flags of the image. The token is python-load-flags=<hex>.
# The answer depends on the arguments only. It is asked for several times per import, so it is kept.
$script:TcpkDependentLoadInfoCache = @{}
function Get-TcpkDependentLoadInfo {
    [CmdletBinding()]
    param([int]$Flags = 0, [AllowEmptyString()][string]$Runtime = '')
    $f = $Flags -band 0x1F00
    $ck = "$f|$Runtime"
    if ($script:TcpkDependentLoadInfoCache.ContainsKey($ck)) { return $script:TcpkDependentLoadInfoCache[$ck] }
    $appDir = (($f -band 0x1200) -ne 0)
    $ownDir = (($f -band 0x100) -ne 0)
    $noDir  = ($f -ne 0 -and -not $appDir -and -not $ownDir)
    $s32    = ($noDir -and ($f -band 0x800) -ne 0)
    $places = New-Object 'System.Collections.Generic.List[string]'
    if ($ownDir) { $places.Add("the importer's own directory") }
    if ($appDir) { $places.Add('the application directory') }
    if (($f -band 0x1400) -ne 0) { $places.Add('directories the process adds at run time') }
    if (($f -band 0x1800) -ne 0) { $places.Add('System32') }
    $txt = $places.ToArray() -join ', '
    if ($places.Count -eq 1) { $txt = "$txt only" }
    $tokens = @()
    if ($s32) {
        $tokens = @('dependent-load-flags=0x800')
        if (($f -band 0x400) -ne 0) { $tokens += 'dependent-load-user-dirs=true' }
    } elseif ($f -ne 0) {
        $tokens = @('dependent-load-flags=0x{0:X}' -f $f)
    }
    $asks = 'the importer asks the loader to resolve its static imports from'
    $limit = "The importer's DependentLoadFlags limit the search for its static imports to"
    if ($Runtime) {
        $tokens = @('python-load-flags=0x{0:X}' -f $f)
        $asks = "$Runtime loads an extension module so that its static imports are resolved from"
        $limit = "The flags $Runtime loads an extension module with limit the search for its static imports to"
    }
    $r = [pscustomobject]@{
        Flags = $f; Restricted = ($f -ne 0); AppDir = $appDir; ImporterDir = $ownDir
        NoPlantDir = $noDir; System32Only = $s32; Places = $txt; Tokens = [string[]]$tokens
        Asks = $asks; Limit = $limit; Runtime = $Runtime
    }
    $script:TcpkDependentLoadInfoCache[$ck] = $r
    return $r
}

# Of several directories the loader searches for one name, the one that decides the finding: the
# first a standard user can write; else the first whose ACL was not read, so "not evaluated" is not
# hidden behind a clean one; else the first. Returns { Dir; Writable }.
function Select-TcpkPlantSearchDir {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][AllowEmptyString()][string[]]$Dirs = @())
    $first = $null
    $unread = $null
    foreach ($d in @($Dirs)) {
        if ([string]::IsNullOrWhiteSpace($d)) { continue }
        $x = [pscustomobject]@{ Dir = $d; Writable = (Get-TcpkDllLoadDirWritable -Dir $d) }
        if ($x.Writable.Writable) { return $x }
        if ($null -eq $first) { $first = $x }
        if ($null -eq $unread -and -not $x.Writable.Evaluated) { $unread = $x }
    }
    if ($null -ne $unread) { return $unread }
    if ($null -ne $first) { return $first }
    return [pscustomobject]@{ Dir = ''; Writable = $null }
}

function Resolve-TcpkDllPlantability {
<#
.SYNOPSIS
    Decide whether an imported module name is plantable, for every DLL-planting check.
.DESCRIPTION
    Pure decision over the importer and the name, in the order documented at the top of
    _DllResolve.ps1. The only I/O is cached: the scan-host KnownDLL set, the System32 probe,
    the importer and application directory listings, the importer manifest and the private
    assemblies it names, the *.deps.json beside a managed importer, and directory ACLs.
.PARAMETER Name
    The imported module string as found (any case, may lack .dll, may be a path).
.PARAMETER LoadKind
    'import' for a static import, 'delay' for a delay import. Managed P/Invoke uses 'import'.
.PARAMETER ImporterPath
    Full path of the importing image. Its directory, extension and manifest are used.
.PARAMETER ImporterInfo
    Read-TcpkPe object for the importer. Read from ImporterPath when not given.
.PARAMETER AppDir
    The application (exe) directory, when the caller knows it. Used for the shipped-names set
    and as the application-directory step for a non-exe native importer.
.PARAMETER SearchPaths
    Managed only: the effective DefaultDllImportSearchPaths value, or $null when absent.
.PARAMETER Managed
    The import is a managed P/Invoke (assembly directory probed by full path first).
.PARAMETER Bitness
    Managed only: '32' or '64' when the caller knows what the assembly runs as. Selects the
    KnownDLL set, the system directory and the native asset folders. Default: a 64-bit process, and
    native asset folders of every Windows architecture. A native importer's header decides.
.PARAMETER ProbeDirs
    Managed only: further folders the runtime searches for native libraries, for a caller that
    knows them (the *.deps.json files beside the assembly and in AppDir are read anyway).
.OUTPUTS
    [pscustomobject] Stem, Verdict, Class, Reason, ReasonText, LoadDir, Writable, Confidence,
    SetSource, Basis, DependentLoadSystem32, Bitness, LoadKind, DependentLoadFlags,
    DependentLoadNoCwdPath, Addon, Package.
    DependentLoadFlags holds the LOAD_LIBRARY_SEARCH_* bits of the image that govern this import (0
    for a delay or managed import). DependentLoadSystem32: they leave only System32 (and directories
    the process adds). DependentLoadNoCwdPath: the current directory and PATH are not searched,
    because of those flags, the flags Python loads the importer with, or the package it is in.
    Addon: the Get-TcpkAddonSearchInfo record that governs this import, or $null.
    Package: the Get-TcpkPackageContext record of the importer, or $null.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][AllowNull()][string]$Name,
        [ValidateSet('import', 'delay')][string]$LoadKind = 'import',
        [AllowEmptyString()][AllowNull()][string]$ImporterPath = '',
        $ImporterInfo = $null,
        [AllowEmptyString()][AllowNull()][string]$AppDir = '',
        [Nullable[int]]$SearchPaths = $null,
        [switch]$Managed,
        [ValidateSet('', '32', '64')][string]$Bitness = '',
        [AllowNull()][AllowEmptyCollection()][string[]]$ProbeDirs = @()
    )

    $raw  = "$Name"
    $stem = ''

    $make = {
        param($Verdict, $Class, $Reason, $Text, $LoadDir, $Writable, $Confidence, $SetSource)
        $basis = 'Inferred'
        if ($Confidence -eq 'Confirmed') { $basis = 'Measured' }
        $txt = $Text
        $lead = ($Verdict -eq 'app-dir-lead' -or $Verdict -eq 'phantom-lead')
        if ($dl.NoPlantDir -and $lead) {
            # The verdict is kept (amendment D), so the lead clause is stated as conditional
            # on the flag not applying instead of contradicting it.
            $txt = "$($dl.Tokens[0]): $($dl.Asks) $($dl.Places), so the following holds only where that flag is not applied to this load (verdict kept, not suppressed): $Text"
        } elseif ($dl.Restricted -and $Verdict -ne 'skip') {
            $txt = "$Text ($($dl.Tokens[0]): $($dl.Asks) $($dl.Places))"
        }
        [pscustomobject]@{
            Stem                  = $stem
            Verdict               = $Verdict
            Class                 = $Class
            Reason                = $Reason
            ReasonText            = $txt
            LoadDir               = "$LoadDir"
            Writable              = $Writable
            Confidence            = $Confidence
            SetSource             = $SetSource
            Basis                 = $basis
            DependentLoadSystem32 = [bool]$dl.System32Only
            # Importer bitness ('64' until the PE header has been read): a 32-bit importer
            # sees %SystemRoot%\System32 redirected, which the PATH step must follow.
            Bitness               = $(if ("$bits" -eq '32') { '32' } else { '64' })
            LoadKind              = $LoadKind
            DependentLoadFlags    = $(if ($dl.Runtime) { 0 } else { [int]$dl.Flags })
            DependentLoadNoCwdPath = ([bool]$dl.Restricted -or $null -ne $pkg)
            Addon                 = $addon
            Package               = $pkg
        }
    }
    $dl = Get-TcpkDependentLoadInfo -Flags 0
    $addon = $null
    $pkg = $null

    # 1. blank
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return (& $make 'skip' 'blank' 'blank' 'empty module name; nothing to resolve' '' $null '' '')
    }
    $trim = $raw.Trim()

    # Invalid characters: no file of this name can exist on Windows, and .NET Framework path
    # APIs throw on some of them, so this runs before anything joins the name into a path.
    $bad = $false
    foreach ($ch in $trim.ToCharArray()) { if ([int]$ch -lt 32) { $bad = $true; break } }
    if (-not $bad -and $trim.IndexOfAny($script:TcpkWinBadNameChars) -ge 0) { $bad = $true }
    if (-not $bad -and $trim.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -ge 0) { $bad = $true }
    if (-not $bad) {
        $colon = $trim.IndexOf(':')
        if ($colon -ge 0) {
            $driveOk = ($colon -eq 1 -and [char]::IsLetter($trim[0]))
            if (-not $driveOk -or $trim.IndexOf(':', $colon + 1) -ge 0) { $bad = $true }
        }
    }
    $stem = ConvertTo-TcpkDllStem -Name $trim
    if ($bad -or -not $stem) {
        return (& $make 'skip' 'invalid' 'invalid-name-chars' "module name '$trim' contains characters that are not valid in a Windows file name, so no file of that name can be planted" '' $null '' '')
    }

    # Importer facts.
    $impDir = Get-TcpkDllParentDir -Path $ImporterPath
    $impExt = ''
    if ($ImporterPath) {
        try { $impExt = [System.IO.Path]::GetExtension($ImporterPath).ToLowerInvariant() } catch { $impExt = '' }
    }
    $info = $ImporterInfo
    if ($null -eq $info -and $ImporterPath -and -not $Managed) {
        try { if ([System.IO.File]::Exists($ImporterPath)) { $info = Read-TcpkPe -Path $ImporterPath } } catch { $info = $null }
    }
    $bits = '64'
    if (-not $Managed -and $null -ne $info) {
        $p64 = $info.PSObject.Properties['IsPE32Plus']
        if ($p64 -and -not $p64.Value) { $bits = '32' }
    }
    if ($Managed -and $Bitness) { $bits = $Bitness }
    if (-not $Managed -and $LoadKind -eq 'import' -and $null -ne $info) {
        $pd = $info.PSObject.Properties['DependentLoadFlags']
        if ($pd -and $null -ne $pd.Value) {
            $flags = 0
            try { $flags = [int]$pd.Value } catch { $flags = 0 }
            $dl = Get-TcpkDependentLoadInfo -Flags $flags
        }
    }

    if ($impDir) { $pkg = Get-TcpkPackageContext -Dir $impDir }
    if (-not $Managed -and $LoadKind -eq 'import' -and -not $dl.Restricted) {
        $addon = Get-TcpkAddonSearchInfo -ImporterPath $ImporterPath -Info $info -Top $AppDir
        if ($addon -and $addon.Flags) { $dl = Get-TcpkDependentLoadInfo -Flags $addon.Flags -Runtime $addon.Runtime }
    }

    # The directory the application-directory step searches. A managed import probes the
    # assembly directory; a process image's own directory is the application directory; a
    # native DLL is searched for in the exe directory, which is AppDir when the caller knows it.
    $searchDir = $impDir
    if (-not $Managed -and -not ($script:TcpkProcessImageExts -contains $impExt) -and $AppDir) { $searchDir = $AppDir }
    # Every directory a plant could be taken from ahead of System32, in search order. The steps
    # below report the one that decides (Select-TcpkPlantSearchDir).
    #   DependentLoadFlags 0x100 searches the importer's folder first; without 0x200 or 0x1000 the
    #   application directory is not searched at all.
    #   A managed import searches the native asset folders before the assembly directory.
    $searchDirs = @($searchDir)
    if ($dl.ImporterDir -and $impDir) {
        $searchDirs = @($impDir)
        if ($dl.AppDir) { $searchDirs = @($impDir, $searchDir) | Select-Object -Unique }
    } elseif ($addon -and $impDir) {
        #   A .node, and a .pyd of an older Python, is loaded with its own folder in the place of the
        #   application directory. With the version not known both may be searched.
        $searchDirs = @($impDir)
        if ($addon.SearchesApp) { $searchDirs = @($impDir, $searchDir) | Select-Object -Unique }
    }
    #   The folders of a package come before the folder of the program.
    if ($pkg -and -not $dl.Restricted) { $searchDirs = @(@($pkg.SearchDirs) + @($searchDirs) | Select-Object -Unique) }
    $nativeDirs = @()

    # 2. path-qualified
    $isPath = ($trim.IndexOf('\') -ge 0 -or $trim.IndexOf('/') -ge 0 -or ($trim.Length -ge 2 -and $trim[1] -eq ':'))
    if ($isPath) {
        $cut = [Math]::Max($trim.LastIndexOf('\'), $trim.LastIndexOf('/'))
        $dirPart = ''
        if ($cut -ge 0) { $dirPart = $trim.Substring(0, $cut) } else { $dirPart = $trim.Substring(0, 2) }
        if ($cut -eq 0) { $dirPart = $trim.Substring(0, 1) }
        $rooted = ($trim.StartsWith('\') -or $trim.StartsWith('/') -or ($trim.Length -ge 2 -and $trim[1] -eq ':'))
        $dirFull = $dirPart
        if (-not $rooted -and $impDir) {
            try { $dirFull = [System.IO.Path]::Combine($impDir, $dirPart) } catch { $dirFull = $dirPart }
        }
        $w = Get-TcpkDllLoadDirWritable -Dir $dirFull
        $wt = Format-TcpkDllWritable $w
        $conf = 'Inferred'
        if ($w.Evaluated) { $conf = 'Confirmed' }
        if ($w.Evaluated -and $w.Writable) {
            return (& $make 'app-dir-lead' 'absolute' 'path-writable-dir' "loaded by explicit path from $dirFull, which is $wt; KnownDLL status does not protect an explicit path" $dirFull $w $conf '')
        }
        return (& $make 'not-plantable' 'absolute' 'path-qualified' "loaded by explicit path from $dirFull, which is $wt; the loader searches only that path" $dirFull $w $conf '')
    }

    # 3. API set contract
    if (Test-TcpkIsApiSetName -Name $trim) {
        return (& $make 'host-resolved' 'apiset' 'api-set-prefix' "API set contract name ($stem): the loader routes api- and ext- names through the API set schema to a host DLL before any directory search, so no file of this name is loaded from disk; an unmapped contract is a dynamic question and is not reported statically" '' $null 'Inferred' '')
    }

    # 4. kernel-mode importer
    if (Test-TcpkIsKernelImage -Info $info) {
        return (& $make 'skip' 'kernel-image' 'kernel-import' 'importer is a kernel-mode image (Subsystem 1, imports kernel modules, no ntdll.dll); its imports are bound by the kernel image loader, not the user-mode DLL search order' '' $null 'Inferred' '')
    }

    # 5. node.exe delay import from a .node addon
    if ($LoadKind -eq 'delay' -and $stem -eq 'node.exe' -and $impExt -eq '.node') {
        return (& $make 'host-resolved' 'exe-delay-host' 'node-exe-host' 'delay import of node.exe from a .node addon: the node-gyp delay-load hook returns the host process module for this name, so no directory is searched' '' $null 'Inferred' '')
    }

    # 5b. the interpreter itself, imported by a Python extension module
    if ($impExt -eq '.pyd' -and (ConvertTo-TcpkPythonVersion $stem)) {
        return (& $make 'host-resolved' 'python-host' 'python-runtime-host' "$stem is the interpreter that loads this extension module: it is in the process already, and Windows takes a module of that name from the list of loaded ones before any directory is searched" '' $null 'Inferred' '')
    }

    # 6. managed DefaultDllImportSearchPaths
    if ($Managed -and $null -ne $SearchPaths) {
        $v = [int]$SearchPaths
        $hex = '0x{0:X}' -f $v
        if ((($v -band 0x2) -eq 0) -and (($v -band 0xFFFD) -eq 0x800)) {
            return (& $make 'not-plantable' 'searchpath-system32' 'searchpath-system32' "DefaultDllImportSearchPaths=$hex (System32 without AssemblyDirectory): the runtime loads with LOAD_LIBRARY_SEARCH_SYSTEM32, so the application directory, current directory and PATH are not searched" '' $null 'Inferred' '')
        }
    }
    # 6b. managed, shipped in a native asset folder
    if ($Managed) {
        $nativeDirs = @(Get-TcpkManagedNativeDirs -ImporterPath $ImporterPath -AppDir $AppDir -Bitness $Bitness -ProbeDirs $ProbeDirs)
        if ($nativeDirs.Count) {
            $searchDirs = @($nativeDirs) + @($searchDirs)
            if (-not (Get-TcpkKnownDllSet -Bitness $bits).Set.Contains($stem)) {
                foreach ($nd in $nativeDirs) {
                    if (-not (Get-TcpkDllDirNameSet -Dir $nd).Contains($stem)) { continue }
                    $w = Get-TcpkDllLoadDirWritable -Dir $nd
                    return (& $make 'app-dir-lead' 'native-asset' 'deps-native-asset' "$stem ships in $nd, a native library folder of the application's deps.json, which the .NET runtime searches by full path before the assembly directory and the OS search order, so that copy is taken; it is substitutable only if that folder is writable by a lower-privileged user: $nd is $(Format-TcpkDllWritable $w)" $nd $w 'Inferred' '')
                }
            }
        }
    }
    if ($Managed -and $null -ne $SearchPaths) {
        # KnownDLLs (search order step 5) resolve before the application folder (step 7) with or
        # without LOAD_LIBRARY_SEARCH_* flags, so a KnownDLL name under ApplicationDirectory or
        # SafeDirectories falls through to step 7 instead of becoming an application-directory
        # lead. This runs the KnownDLL test ahead of amendment D's step 6 for this branch only;
        # the System32-only branch above already returns not-plantable.
        $appBits = ((($v -band 0x200) -ne 0) -or (($v -band 0x1000) -ne 0))
        if ($appBits -and (Get-TcpkKnownDllSet -Bitness $bits).Set.Contains($stem)) { $appBits = $false }
        if ($appBits) {
            $appDirSp = $impDir
            if ($AppDir) { $appDirSp = $AppDir }
            $w = Get-TcpkDllLoadDirWritable -Dir $appDirSp
            $wt = Format-TcpkDllWritable $w
            $conf = 'Inferred'
            if ($w.Evaluated) { $conf = 'Confirmed' }
            return (& $make 'app-dir-lead' 'searchpath-appdir' 'searchpath-appdir' "DefaultDllImportSearchPaths=$hex includes the application directory and excludes the current directory and PATH: application directory only; $appDirSp is $wt" $appDirSp $w $conf '')
        }
    }

    # 7. KnownDLL on the scan host
    $ks = Get-TcpkKnownDllSet -Bitness $bits
    $setSource = "$($ks.Source)"
    if ($ks.Set.Contains($stem)) {
        $conf = 'Inferred'
        if ($setSource -eq 'live-knowndlls' -or $setSource -eq 'registry') { $conf = 'Confirmed' }
        return (& $make 'not-plantable' 'knowndll' "knowndll-$setSource" "$stem is a KnownDLL on the scan host (set-source=$setSource), mapped from the KnownDLL section before the application directory is searched; this describes the scan host, not necessarily the target" '' $null $conf $setSource)
    }

    # 8. SxS dependency declared by the importer manifest
    if ($ImporterPath) {
        $deps = Get-TcpkPeManifestDeps -Path $ImporterPath
        if ($deps.Contains($stem)) {
            return (& $make 'host-resolved' 'sxs-assembly' 'sxs-dependent' "the importer manifest declares a side-by-side dependency that supplies $stem; the SxS step resolves it before the application directory, so a loose copy in a searched directory is not loaded" '' $null 'Inferred' $setSource)
        }
        # 8b. private side-by-side assembly shipped with the application
        $priv = (Get-TcpkSxsPrivateAssemblyMap -Path $ImporterPath -AppDir $AppDir)[$stem]
        if ($priv) {
            # The SxS step gives the loader a full path, so the search flags do not apply.
            $dl = Get-TcpkDependentLoadInfo -Flags 0
            $w = Get-TcpkDllLoadDirWritable -Dir $priv.Dir
            $wt = Format-TcpkDllWritable $w
            if ($priv.Exists) {
                return (& $make 'host-resolved' 'sxs-private' 'sxs-private-assembly' "the importer manifest depends on the private side-by-side assembly $($priv.Assembly), which supplies $stem from $($priv.Dir); the SxS step resolves it before the application directory, so a loose copy in a searched directory is not loaded; that folder is $wt" $priv.Dir $w 'Inferred' $setSource)
            }
            return (& $make 'phantom-lead' 'sxs-private-missing' 'sxs-private-file-missing' "the importer manifest depends on the private side-by-side assembly $($priv.Assembly); its manifest $($priv.Manifest) lists $stem and the file is not in $($priv.Dir), the one folder the SxS step takes it from; $($priv.Dir) is $wt" $priv.Dir $w 'Inferred' $setSource)
        }
    }

    # 9. shipped beside the importer or in the application directory
    $where = ''
    if ($impDir -and (Get-TcpkDllDirNameSet -Dir $impDir).Contains($stem)) {
        $where = $impDir
    } elseif ($AppDir -and (Get-TcpkDllDirNameSet -Dir $AppDir).Contains($stem)) {
        $where = $AppDir
    } else {
        $more = @()
        if ($pkg) { $more += @($pkg.SearchDirs) }
        if ($addon -and $addon.RuntimeDir) { $more += $addon.RuntimeDir }
        foreach ($m in $more) { if ((Get-TcpkDllDirNameSet -Dir $m).Contains($stem)) { $where = $m; break } }
    }
    if ($where) {
        $w = Get-TcpkDllLoadDirWritable -Dir $where
        $wt = Format-TcpkDllWritable $w
        $conf = 'Inferred'
        if ($w.Evaluated) { $conf = 'Confirmed' }
        return (& $make 'app-dir-lead' 'bundled-beside' 'bundled-beside' "$stem ships in $where, so the loader takes that copy; it is substitutable only if that directory is writable by a lower-privileged user: $where is $wt" $where $w $conf $setSource)
    }

    # 10. present in the system directory on the scan host
    $inSys = Test-TcpkDllInSystemDirs -Stem $stem -Bitness $bits
    $w = $null
    $wt = 'writability not evaluated (writable=not-evaluated)'
    $pick = Select-TcpkPlantSearchDir -Dirs $searchDirs
    if ($pick.Dir) {
        $searchDir = $pick.Dir
        $w = $pick.Writable
        $wt = Format-TcpkDllWritable $w
    }
    # A folder that is searched only on the strength of the application's deps.json is not measured.
    $conf = 'Confirmed'
    if ($nativeDirs -contains $searchDir) { $conf = 'Inferred' }
    $firstTxt = 'the application directory is'
    if ($nativeDirs -contains $searchDir) { $firstTxt = 'the native library folders of the deps.json and the assembly directory are' }
    elseif ($addon -and $addon.SearchesApp) { $firstTxt = "the folder of the module and the application directory are" }
    elseif ($addon) { $firstTxt = "$($addon.Runtime) loads the module so that the folder of the module is" }
    elseif ($dl.ImporterDir) { $firstTxt = 'the directories its DependentLoadFlags add are' }
    elseif ($pkg) { $firstTxt = 'the package and the folder of the program are' }
    if ($inSys -eq $true) {
        return (& $make 'app-dir-lead' 'system32-name' 'system32-appdir-precedes' "$stem exists in the system directory of the scan host (System32/SysWOW64, System or the Windows directory) but is not a KnownDLL there; $firstTxt searched before them, so a copy planted in $searchDir wins: $searchDir is $wt" $searchDir $w $conf $setSource)
    }

    # 11. phantom
    $reach = 'the search reaches the current directory and PATH'
    if ($pkg) { $reach = 'the search ends in the folders of the package, the folder of the program and System32, without the current directory and PATH' }
    elseif ($dl.Runtime) { $reach = "the search ends in the directories $($dl.Runtime) names when it loads the module, without the current directory and PATH" }
    elseif ($dl.Restricted -and -not $dl.NoPlantDir) { $reach = 'the search ends in the directories its DependentLoadFlags name, without the current directory and PATH' }
    if ($Managed -and $impDir) { $wt = "$wt; the runtime probes the assembly directory $impDir by full path before the OS search" }
    if ($null -eq $inSys) {
        return (& $make 'phantom-lead' 'phantom' 'phantom-resolves-nowhere' "$stem is not shipped beside the importer, not a KnownDLL and not side-by-side; the system directory could not be probed on this host (system-probe=skipped), so if it is absent there too $reach; $searchDir is $wt" $searchDir $w 'Inferred' $setSource)
    }
    return (& $make 'phantom-lead' 'phantom' 'phantom-resolves-nowhere' "$stem resolves nowhere the loader looks (not shipped beside the importer, not a KnownDLL, not side-by-side, not in the system directory: system-resolved=false), so $reach; $searchDir is $wt" $searchDir $w $conf $setSource)
}
