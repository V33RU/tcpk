#requires -Version 5.1
# Where the WebView2 hosts of an audited target take their runtime from, and what a standard user
# can do to it. Used by Test-TcpkWv2Sideload. No findings are created here.
#
#   Get-TcpkWv2Layout          hosts, shipped runtimes and data folders in the tree (one walk)
#   Get-TcpkWv2IlFolders       browserExecutableFolder literals in managed code
#   Get-TcpkWv2PolicyFolders   the BrowserExecutableFolder policy values of HKLM
#   Resolve-TcpkWv2Folder      one configured folder text as a local directory, or why not
#   Get-TcpkWv2RuntimeRisk     can a standard user change or create the files the host runs
#   Get-TcpkWv2HostLoader      loader context of a set of host programs
#   Get-TcpkWv2Grade           severity, confidence and evidence of one runtime folder
#
# LOADER FACTS (WebView2 documentation, from memory; nothing is run):
#   - A host creates its browser environment through the WebView2 loader (WebView2Loader.dll, or
#     its static library linked into the exe). The loader takes the runtime from the
#     WEBVIEW2_BROWSER_EXECUTABLE_FOLDER environment variable, the policy value under
#     HKLM or HKCU\SOFTWARE\Policies\Microsoft\Edge\WebView2\BrowserExecutableFolder whose name is
#     the exe file name (or the AUMID) of the host, or the browserExecutableFolder argument, and
#     otherwise from the installed Evergreen runtime. Which of the first three wins when more than
#     one is set is not established here, so a host with two different folders gets no sure tie.
#   - The runtime folder holds msedgewebview2.exe (documented). The loader maps
#     EBWebView\<arch>\EmbeddedBrowserWebView.dll from that folder into the host process and the
#     browser process msedgewebview2.exe is started from it as a child of the host, with the host's
#     token (layout and token from memory of the fixed-version runtime, not measured). Whoever can
#     change or create those files runs code as the account that runs the host.
#   - Without a userDataFolder argument the data folder is '<exe file name>.WebView2' beside the
#     exe, with an EBWebView folder in it (documentation, from memory). It holds cookies, cache and
#     local storage of the embedded browser.
# HKCU policy values and the user environment reach only the processes of that user: they are the
# scanning user's state, not the target's, and are not read.

$script:TcpkWv2Markers = @('WebView2Loader.dll', 'Microsoft.Web.WebView2.Core.dll',
    'Microsoft.Web.WebView2.WinForms.dll', 'Microsoft.Web.WebView2.Wpf.dll')
# Texts of the WebView2 loader. An exe that links the static loader carries them; Read through
# Test-TcpkFileContainsAny, which looks at the UTF-16 views as well.
$script:TcpkWv2LoaderTexts = @('WEBVIEW2_BROWSER_EXECUTABLE_FOLDER', 'EmbeddedBrowserWebView.dll')
$script:TcpkWv2FileCap = 50000      # files and directories walked
$script:TcpkWv2HostCap = 32         # host programs whose loader context is read
$script:TcpkWv2ScanCap = 64         # exes read for the static loader texts, assemblies read for IL
$script:TcpkWv2RuntimeCap = 16      # runtime folders measured
$script:TcpkWv2PolicyCap = 256      # policy values looked at
$script:TcpkWv2IlApis = @('CreateAsync', 'CreateWithOptionsAsync', 'set_BrowserExecutableFolder')

# The WebView2 parts of one tree, from a single walk with the loop-safe walker.
# Returns [pscustomobject]@{ Hosts (string[]); Runtimes (string[]); DataDirs (string[]);
# MarkerDirs (string[]); Capped (string[]: what a cap cut short) }.
#   Runtimes   directories that hold msedgewebview2.exe. A folder named EBWebView is the data
#              folder (or a part of a runtime), never a runtime by its name.
#   Hosts      exes beside a WebView2 marker file (WebView2Loader.dll, the managed WebView2
#              assemblies), else exes that carry the texts of the static loader. Never an exe inside
#              a runtime folder.
#   DataDirs   directories named '*.WebView2' that hold an EBWebView folder
function Get-TcpkWv2Layout {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)
    $ci = [System.StringComparer]::OrdinalIgnoreCase
    $runtimes = New-Object 'System.Collections.Generic.List[string]'
    $markerDirs = New-Object 'System.Collections.Generic.HashSet[string]' ($ci)
    $dataDirs = New-Object 'System.Collections.Generic.List[string]'
    $exes = New-Object 'System.Collections.Generic.List[object]'
    $capped = New-Object 'System.Collections.Generic.List[string]'
    $seen = 0
    foreach ($it in @(Get-TcpkChildItemSafe -Path $Root | Select-Object -First ($script:TcpkWv2FileCap + 1))) {
        $seen++
        if ($seen -gt $script:TcpkWv2FileCap) { $capped.Add("tree walk stopped after $($script:TcpkWv2FileCap) items"); break }
        if ($it.PSIsContainer) {
            if ("$($it.Name)".EndsWith('.WebView2', [System.StringComparison]::OrdinalIgnoreCase) -and
                [System.IO.Directory]::Exists([System.IO.Path]::Combine($it.FullName, 'EBWebView'))) { $dataDirs.Add($it.FullName) }
            continue
        }
        $name = "$($it.Name)"
        if ($name -ieq 'msedgewebview2.exe') { if (-not $runtimes.Contains($it.DirectoryName)) { $runtimes.Add($it.DirectoryName) }; continue }
        if ($script:TcpkWv2Markers -contains $name) { [void]$markerDirs.Add($it.DirectoryName) }
        if ("$($it.Extension)" -ieq '.exe') { $exes.Add($it) }
    }
    if ($capped.Count) { Write-Verbose "Test-TcpkWv2Sideload: $($capped[0]) under '$Root'" }

    $rtKeys = @($runtimes | ForEach-Object { (ConvertTo-TcpkLoaderKey $_) + '\' })
    $inRuntime = {
        param([string]$P)
        $k = ConvertTo-TcpkLoaderKey $P
        foreach ($r in $rtKeys) { if ($k.StartsWith($r, [System.StringComparison]::Ordinal)) { return $true } }
        return $false
    }
    $hosts = New-Object 'System.Collections.Generic.List[string]'
    $rest = New-Object 'System.Collections.Generic.List[object]'
    foreach ($e in $exes) {
        if (& $inRuntime $e.FullName) { continue }
        if ($markerDirs.Contains($e.DirectoryName)) { $hosts.Add($e.FullName) } else { $rest.Add($e) }
    }
    if (-not $hosts.Count -and $rest.Count) {
        $n = 0
        foreach ($e in $rest) {
            if (Test-TcpkCheckBudgetExpired) { $capped.Add('time budget used up while reading exes for the WebView2 loader'); break }
            if (++$n -gt $script:TcpkWv2ScanCap) { $capped.Add("exes read for the static WebView2 loader: stopped after $($script:TcpkWv2ScanCap)"); break }
            if (Test-TcpkIsFrameworkFile $e.Name) { continue }
            if (Test-TcpkFileContainsAny -Path $e.FullName -Needles $script:TcpkWv2LoaderTexts -CaseSensitive) { $hosts.Add($e.FullName) }
        }
    }
    if ($hosts.Count -gt $script:TcpkWv2HostCap) {
        $capped.Add("WebView2 host programs: $($hosts.Count) found, the first $($script:TcpkWv2HostCap) looked at")
        $keep = @($hosts | Select-Object -First $script:TcpkWv2HostCap)
        $hosts = New-Object 'System.Collections.Generic.List[string]'
        foreach ($h in $keep) { $hosts.Add($h) }
    }
    [pscustomobject]@{
        Hosts = $hosts.ToArray(); Runtimes = $runtimes.ToArray(); DataDirs = $dataDirs.ToArray()
        MarkerDirs = [string[]]@($markerDirs); Capped = $capped.ToArray()
    }
}

# The first argument of a call when it is a string literal: the literal, '' for null, $null when it
# is computed. Arguments are pushed in order, so with n parameters the first is n pushes back, as
# long as each argument is pushed by one instruction. Get-TcpkProgIdArgument answers a different
# question: it refuses a call whose later string argument is not empty (a remote server name),
# while here the later arguments (the data folder, the options) can be anything.
$script:TcpkWv2SinglePush = @('ldstr', 'ldnull', 'ldsfld', 'ldc.i8', 'ldc.r4', 'ldc.r8')
function Get-TcpkWv2FolderArgument {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Call, [int]$ParameterCount)
    if ($ParameterCount -lt 1) { return $null }
    $cur = $Call
    for ($i = $ParameterCount; $i -ge 1; $i--) {
        do { $cur = $cur.Previous } while ($cur -and "$($cur.OpCode.Name)" -eq 'nop')
        if (-not $cur) { return $null }
        $op = "$($cur.OpCode.Name)"
        if ($i -gt 1) {
            if ($script:TcpkWv2SinglePush -notcontains $op -and $op -notlike 'ldc.i4*' -and $op -notlike 'ldloc*' -and $op -notlike 'ldarg*') { return $null }
            continue
        }
        if ($op -eq 'ldstr') { return "$($cur.Operand)" }
        if ($op -eq 'ldnull') { return '' }
    }
    return $null
}

# browserExecutableFolder literals in the managed code of the target: the first argument of
# CoreWebView2Environment.CreateAsync / CreateWithOptionsAsync and the value given to
# CoreWebView2CreationProperties.BrowserExecutableFolder (WinForms and WPF controls). Only call
# sites count; a folder name elsewhere in a binary ties nothing. A native host passes the folder
# to CreateCoreWebView2EnvironmentWithOptions, which cannot be followed in machine code: not read.
# Writes [pscustomobject]@{ Folder; File; Site; Api }, one per literal and file.
#   -Paths  managed files to read (at most $script:TcpkWv2ScanCap)
#   -Open   list that takes a line for each file whose IL could not be read to the end
function Get-TcpkWv2IlFolders {
    [CmdletBinding()]
    param([AllowEmptyCollection()][string[]]$Paths = @(), [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    $n = 0
    foreach ($p in @($Paths | Where-Object { $_ })) {
        if (++$n -gt $script:TcpkWv2ScanCap) { $Open.Add("managed files read for browserExecutableFolder: stopped after $($script:TcpkWv2ScanCap)"); break }
        if (Test-TcpkCheckBudgetExpired) { $Open.Add('time budget used up while reading managed code for browserExecutableFolder'); break }
        $asm = Get-TcpkCecilAssembly -DllPath $p
        if (-not $asm) { continue }
        $found = [ordered]@{}
        try {
            $mod = $asm.MainModule
            $refs = @($mod.GetMemberReferences() | Where-Object {
                $script:TcpkWv2IlApis -contains "$($_.Name)" -and "$($_.DeclaringType.FullName)".StartsWith('Microsoft.Web.WebView2.', [System.StringComparison]::Ordinal) })
            if (-not $refs.Count) { continue }
            foreach ($t in $mod.GetTypes()) {
                foreach ($m in $t.Methods) {
                    if (-not $m.HasBody) { continue }
                    foreach ($ins in $m.Body.Instructions) {
                        if ("$($ins.OpCode.Name)" -notlike 'call*') { continue }
                        $ref = $ins.Operand -as [Mono.Cecil.MethodReference]
                        if (-not $ref -or $script:TcpkWv2IlApis -notcontains "$($ref.Name)") { continue }
                        if (-not "$($ref.DeclaringType.FullName)".StartsWith('Microsoft.Web.WebView2.', [System.StringComparison]::Ordinal)) { continue }
                        $v = Get-TcpkWv2FolderArgument -Call $ins -ParameterCount $ref.Parameters.Count
                        if (-not $v -or $found.Contains($v)) { continue }
                        $found[$v] = [pscustomobject]@{ Folder = $v; File = $p; Site = "$($t.FullName)::$($m.Name)"; Api = "$($ref.DeclaringType.Name).$($ref.Name)" }
                    }
                }
            }
        } catch {
            $Open.Add("$p (IL not read to the end: $($_.Exception.Message))")
        }
        foreach ($x in @($found.Values)) { $x }
    }
}

# The values of HKLM\SOFTWARE\Policies\Microsoft\Edge\WebView2\BrowserExecutableFolder, in both
# registry views. Returns [pscustomobject]@{ Ok; Error; Entries = @({ Name; Value; Kind; View }) }.
# Ok=$false: a view could not be read, which is not a clean result. An absent key is measured.
function Get-TcpkWv2PolicyFolders {
    [CmdletBinding()]
    param()
    $key = 'HKLM\SOFTWARE\Policies\Microsoft\Edge\WebView2\BrowserExecutableFolder'
    $res = [pscustomobject]@{ Ok = $true; Error = ''; Key = $key; Entries = @() }
    $list = New-Object 'System.Collections.Generic.List[object]'
    foreach ($r in @(Get-TcpkRegKeyBothViews -Key $key)) {
        if (-not $r) { continue }
        if (-not $r.Ok) { $res.Ok = $false; $res.Error = "$($r.Error)"; continue }
        if (-not $r.Exists) { continue }
        foreach ($v in @($r.Values | Select-Object -First $script:TcpkWv2PolicyCap)) {
            if (-not $v -or -not "$($v.Name)" -or @('String', 'ExpandString') -notcontains "$($v.Kind)" -or -not "$($v.Value)".Trim()) { continue }
            $list.Add([pscustomobject]@{ Name = "$($v.Name)"; Value = "$($v.Value)"; Kind = "$($v.Kind)"; View = "$($r.View)" })
        }
        if (@($r.Values).Count -gt $script:TcpkWv2PolicyCap) { Write-Verbose "Test-TcpkWv2Sideload: only the first $($script:TcpkWv2PolicyCap) values of $key were looked at" }
    }
    $res.Entries = $list.ToArray()
    return $res
}

# One folder text as the loader would use it. Returns [pscustomobject]@{ State; Path; Detail }:
#   local       Path is a local directory, measured next
#   relative    no root: resolved against -BaseDir (the program folder). Which folder WebView2
#               takes a relative path from is not established here; the caller treats it as a lead.
#   network     on a share or a mapped drive: never opened
#   unresolved  a %VAR% that is not known for the loader, or one the loader is not known to expand
#   invalid     anything else
# -Expand: the text comes from a value the reader expands (REG_EXPAND_SZ, a service environment).
function Resolve-TcpkWv2Folder {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][string]$Value, [AllowEmptyString()][string]$BaseDir = '', [switch]$Expand,
        [string]$Identity = 'none-found', [AllowNull()]$LoaderEnv
    )
    $res = [pscustomobject]@{ State = 'invalid'; Path = ''; Detail = '' }
    $v = "$Value".Trim().Trim('"').Trim()
    if (-not $v) { return $res }
    if ($v.Contains('%')) {
        if (-not $Expand) { $res.State = 'unresolved'; $res.Detail = 'a %VAR% that WebView2 is not known to expand'; return $res }
        $x = Expand-TcpkLoaderEnvString -Value $v -Identity $Identity -LoaderEnv $LoaderEnv
        if (-not $x.Complete) { $res.State = 'unresolved'; $res.Detail = "not known for the loader: $(@($x.Unresolved) -join ',')"; return $res }
        $v = "$($x.Value)"
    }
    $loc = Get-TcpkPathLocality -Path $v
    switch ("$($loc.Class)") {
        'local' { $res.State = 'local'; $res.Path = $v.TrimEnd('\', '/'); if ($res.Path.Length -eq 2) { $res.Path += '\' } }
        'relative' {
            if (-not $BaseDir -or $v.StartsWith('\') -or $v -match '^[A-Za-z]:(?![\\/])') { $res.State = 'invalid'; $res.Detail = 'relative to a drive or to nothing known'; break }
            $res.State = 'relative'
            $res.Path = [System.IO.Path]::Combine($BaseDir, $v.Replace('/', '\').Replace('\', [string][System.IO.Path]::DirectorySeparatorChar)).TrimEnd('\', '/')
        }
        { @('unc', 'webdav', 'mapped-network') -contains $_ } { $res.State = 'network'; $res.Path = $v; $res.Detail = "$($loc.Class)" }
        default { $res.Detail = "$($loc.Class)" }
    }
    return $res
}

# Can a standard user decide what the host runs from one runtime folder?
# Returns [pscustomobject]@{ State; File; Dir; Grants; Unread (string[]); Link }:
#   replaceable           msedgewebview2.exe, or an EBWebView\<arch>\EmbeddedBrowserWebView.dll that
#                         exists, can be overwritten, or removed and created again
#   missing               the folder holds no msedgewebview2.exe and a standard user can create it
#                         (the nearest existing directory accepts it); the DLL then goes beside it
#   folder-accepts-files  the files are protected, but new files can be added to the folder. Which
#                         names msedgewebview2.exe looks for there is not read here: a lead.
#   ''                    none of these. Unread lists the paths whose ACL was not read.
# Link: the folder leads to a share through a link; nothing was opened.
function Get-TcpkWv2RuntimeRisk {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dir)
    $res = [pscustomobject]@{ State = ''; File = ''; Dir = ''; Grants = @(); Unread = @(); Link = '' }
    $link = Get-TcpkServiceDllRemoteLink -Path $Dir
    if ($link) { $res.Link = "$($link.Path)"; return $res }
    $exe = [System.IO.Path]::Combine($Dir, 'msedgewebview2.exe')
    $files = New-Object 'System.Collections.Generic.List[string]'
    $files.Add($exe)
    $eb = [System.IO.Path]::Combine($Dir, 'EBWebView')
    if ([System.IO.Directory]::Exists($eb)) {
        foreach ($a in @(Get-ChildItem -LiteralPath $eb -Directory -Force -ErrorAction SilentlyContinue | Select-Object -First 8)) {
            $f = [System.IO.Path]::Combine($a.FullName, 'EmbeddedBrowserWebView.dll')
            if ([System.IO.File]::Exists($f)) { $files.Add($f) }
        }
    }
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $add = $null
    foreach ($f in $files) {
        $r = Get-TcpkStartedFileRisk -Path $f -Program:($f -eq $exe)
        if ($r.Unread) { $unread.Add("$($r.Unread)"); continue }
        if ($r.State -eq 'replaceable' -or $r.State -eq 'missing') {
            $res.State = "$($r.State)"; $res.File = $f; $res.Dir = "$($r.Dir)"; $res.Grants = @($r.Grants)
            break
        }
        if ($r.State -eq 'folder-accepts-files' -and -not $add) { $add = $r; $res.File = $f }
    }
    if (-not $res.State -and $add) { $res.State = 'folder-accepts-files'; $res.Dir = "$($add.Dir)"; $res.Grants = @($add.Grants) }
    if (-not $res.State) { $res.File = '' }
    $res.Unread = $unread.ToArray()
    return $res
}

# Loader context of a set of host programs: their contexts together, and the HostToken of the
# least complete lookup. -Service keeps only the contexts of that service. -Cache: a hashtable that
# keeps each program's context for one audit.
function Get-TcpkWv2HostLoader {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][string[]]$Hosts = @(), [Parameter(Mandatory)][string]$Root,
        [string]$Service = '', [Parameter(Mandatory)][hashtable]$Cache
    )
    $ctx = New-Object 'System.Collections.Generic.List[object]'
    $token = ''
    foreach ($h in @($Hosts | Where-Object { $_ })) {
        $k = ConvertTo-TcpkLoaderKey $h
        if (-not $Cache.ContainsKey($k)) { $Cache[$k] = Get-TcpkImporterLoaderContext -ImporterPath $h -Root $Root }
        $l = $Cache[$k]
        if (-not $token -or -not (Test-TcpkLoaderLookupComplete -Loader $l)) { $token = "$($l.HostToken)" }
        foreach ($c in @($l.Contexts)) {
            if (-not $c) { continue }
            if ($Service -and ("$($c.Kind)" -ne 'service' -or "$($c.Name)" -ine $Service)) { continue }
            $ctx.Add($c)
        }
    }
    if (-not $token) { $token = 'services:not-evaluated,tasks:not-evaluated,service-dlls:not-evaluated,com:not-evaluated' }
    New-TcpkLoaderSummary -Contexts $ctx.ToArray() -HostToken $token
}

# Severity and confidence of one runtime folder a standard user can write, like every other
# writable load location:
#   HIGH, Confirmed, boundary=true   a host that is tied to this folder for sure runs privileged
#                                    (service, privileged task, COM registration, elevation
#                                    manifest) and the files can be replaced or created
#   HIGH, Inferred                   a privileged host exists but its tie to this folder is not
#                                    sure, or the services, tasks or COM registrations were not all
#                                    read (loader-lookup=incomplete)
#   MEDIUM                           no privileged host. The grant is to a group of ordinary users,
#                                    so whoever runs the application runs what another user put
#                                    there. Confirmed when the files can be replaced or created and
#                                    the folder is the target's (in its tree, or named for one of
#                                    its programs for sure).
# A folder that only accepts new files is a lead (Inferred), like a closed search: MEDIUM with a
# privileged host, LOW without.
# A grant that is the one Windows sets in that place (a ProgramData subfolder, the root of a drive)
# gives INFO while no privileged host was found, also when the lookup was not complete: a healthy
# install there reports nothing above INFO. A privileged host grades it like any other grant.
#   -Sure  loader of the hosts tied for sure; -All  loader of every host the folder may serve
#   -Stock the grant is the Windows default of that place (Get-TcpkStockAclNote)
function Get-TcpkWv2Grade {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Sure, [Parameter(Mandatory)]$All, [Parameter(Mandatory)][string]$State,
        [bool]$Owned, [bool]$NoHost, [bool]$Stock
    )
    $proven = ($State -eq 'replaceable' -or $State -eq 'missing')
    $ldr = $All
    $sev = 'MEDIUM'; $conf = 'Inferred'; $boundary = $false
    $priv = ($Sure.Privileged -or $All.Privileged)
    $open = (-not $priv -and -not $NoHost -and -not (Test-TcpkLoaderLookupComplete -Loader $All))
    if ($Sure.Privileged) { $ldr = $Sure }
    if (-not $proven) {
        if (-not $priv) { $sev = 'LOW'; if ($Stock) { $sev = 'INFO' } }
    } elseif ($Sure.Privileged) {
        $sev = 'HIGH'; $conf = 'Confirmed'; $boundary = $true
    } elseif ($All.Privileged) {
        $sev = 'HIGH'
    } elseif ($Stock) {
        $sev = 'INFO'; if ($Owned -and -not $NoHost) { $conf = 'Confirmed' }
    } elseif ($open) {
        $sev = 'HIGH'
    } elseif ($Owned -and -not $NoHost) {
        $conf = 'Confirmed'
    }
    $ev = @("loader=$($ldr.Token)", "loader-class=$($ldr.Class)", "loader-host=$($ldr.HostToken)")
    if ($open) { $ev += 'loader-lookup=incomplete' }
    if ($boundary) { $ev += 'boundary=true' }
    $note = ''
    if ($NoHost) {
        $note = 'No program of the target was identified as the WebView2 host, so who runs this runtime is not known.'
    } elseif ($All.Privileged -and -not $Sure.Privileged) {
        $note = "Loader context: $($All.Token). Which of the target's WebView2 programs takes its runtime from this folder is not established, so no privilege boundary is claimed; confirm which folder the privileged program uses."
    } else {
        $note = Format-TcpkLoaderText -Loader $ldr
        if ($open -and $sev -eq 'HIGH') { $note += ' Severity stays HIGH for that reason, as a lead; it is MEDIUM when nothing runs the host privileged.' }
    }
    [pscustomobject]@{ Severity = $sev; Confidence = $conf; Boundary = $boundary; Evidence = $ev; Note = $note; Loader = $ldr }
}
