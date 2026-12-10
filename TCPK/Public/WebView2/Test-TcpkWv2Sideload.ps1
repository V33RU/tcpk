function Test-TcpkWv2Sideload {
<#
.SYNOPSIS
    WebView2 runtime and data folders of the target that a standard user can write.

.DESCRIPTION
    A WebView2 host loads EBWebView\<arch>\EmbeddedBrowserWebView.dll from its runtime folder into
    its own process and starts msedgewebview2.exe from it. Whoever can change or create those files
    runs code as the account that runs the host (T1574).

    Examined, for the target only (-Path):
      - the hosts: exes beside WebView2Loader.dll or the managed WebView2 assemblies, or exes that
        link the static WebView2 loader
      - runtime folders shipped in the tree (they hold msedgewebview2.exe)
      - runtime folders configured for the target's hosts: a browserExecutableFolder literal in
        their managed code, an HKLM BrowserExecutableFolder policy value named after one of their
        exes, or WEBVIEW2_BROWSER_EXECUTABLE_FOLDER in the environment of a service that runs one
      - data folders in the tree ('<exe>.WebView2' with an EBWebView folder in it)
    The scanning user's own Edge or WebView2 profile, HKCU policy values and the user environment
    are not looked at: they are not the target's.

    Rules:
      wv2.fixed-version-writable     A runtime shipped in the tree: a standard user can replace
                                     msedgewebview2.exe or EmbeddedBrowserWebView.dll.
      wv2.runtime-redirect-plantable A runtime folder configured for a host of the target, outside
                                     the tree: a standard user can replace those files, or create
                                     the folder or the files when they are missing.
      wv2.sideload-surface           A runtime folder whose files are protected but which accepts
                                     new files. Which names msedgewebview2.exe looks for there is
                                     not read: a lead (Inferred).
      wv2.user-data-writable         A data folder in the tree whose files standard users can
                                     overwrite (cookies, cache, local storage). MEDIUM.
      wv2.runtime-env-redirect       WEBVIEW2_BROWSER_EXECUTABLE_FOLDER in the machine environment
                                     names a folder a standard user can write. Host state: INFO.
      wv2.not-evaluated              What could not be read or was not judged. INFO, Skipped.

    SEVERITY follows who runs the host (Get-TcpkImporterLoaderContext): HIGH with boundary=true when
    a host that is tied to the folder for sure runs privileged (service, privileged scheduled task,
    COM registration, elevation manifest). HIGH as a lead when a privileged host exists but its tie
    to the folder is not sure, or when services, tasks or COM registrations could not all be read
    (loader-lookup=incomplete). MEDIUM otherwise: the grant is to a group of ordinary users, so
    whoever runs the application runs what another user put there. A grant that is the one Windows
    sets in that place (a ProgramData subfolder, the root of a drive) gives INFO while no privileged
    host was found. A folder that only accepts new files is a lead: MEDIUM with a privileged host,
    LOW without. Writability is decided by SID and access mask.

.PARAMETER Path
    File or directory to scan.

.EXAMPLE
    Test-TcpkWv2Sideload -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return }
    $root = Get-TcpkLoadPointRoot $Path
    $lay = Get-TcpkWv2Layout -Root $root
    if (-not $lay.Hosts.Count -and -not $lay.Runtimes.Count -and -not $lay.DataDirs.Count) { return }
    if (-not (Test-TcpkDllResolveOnWindows)) {
        Write-Verbose 'Test-TcpkWv2Sideload: permissions, policy values and service environments are read on Windows only; nothing was judged'
        return
    }

    $open = New-Object 'System.Collections.Generic.List[string]'
    foreach ($c in @($lay.Capped)) { $open.Add($c) }
    $cache = @{}
    $folders = [ordered]@{}
    $configured = @{}
    $rootKey = ConvertTo-TcpkLoaderKey $root
    $relDir = {
        param([string]$P)
        if ($P.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase) -and $P.Length -gt $root.Length) { return $P.Substring($root.Length).TrimStart('\', '/') }
        return $P
    }
    $addTie = {
        param([string]$Dir, [string]$Image, [string]$How, [bool]$Sure, [string]$Service = '', [bool]$Config = $true)
        $k = ConvertTo-TcpkLoaderKey $Dir
        if (-not $folders.Contains($k)) {
            $inTree = ($k -eq $rootKey -or $k.StartsWith($rootKey + '\', [System.StringComparison]::Ordinal))
            $folders[$k] = [pscustomobject]@{ Dir = $Dir; InTree = $inTree; Ties = (New-Object 'System.Collections.Generic.List[object]') }
        }
        if (-not $Image) { return }
        $folders[$k].Ties.Add([pscustomobject]@{ Host = $Image; How = $How; Sure = $Sure; Service = $Service })
        if ($Config) {
            $hk = ConvertTo-TcpkLoaderKey $Image
            if (-not $configured.ContainsKey($hk)) { $configured[$hk] = New-Object 'System.Collections.Generic.HashSet[string]' }
            [void]$configured[$hk].Add($k)
        }
    }
    $judge = {
        param($R, [string]$What)
        if ($R.State -eq 'local' -or $R.State -eq 'relative') { return $true }
        if ($R.State -eq 'network') { $open.Add("$What names $($R.Path), on a share ($($R.Detail)): not opened") }
        elseif ($R.State -eq 'unresolved') { $open.Add("$What could not be resolved: $($R.Detail)") }
        else { $open.Add("$What is not a folder path that was judged ($($R.Detail))") }
        return $false
    }

    # ---- folders configured for the hosts ---------------------------------------------------------
    # browserExecutableFolder literals in managed code beside the hosts. Only the vendor's programs
    # and libraries count toward the caps: framework assemblies (Test-TcpkIsFrameworkFile) and other
    # files would otherwise use them up before the host's own assembly in a self-contained folder.
    $managed = New-Object 'System.Collections.Generic.List[string]'
    foreach ($d in @($lay.MarkerDirs)) {
        $cand = @(Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue | Where-Object {
            @('.exe', '.dll') -contains "$($_.Extension)".ToLowerInvariant() -and
            -not "$($_.Name)".StartsWith('Microsoft.Web.WebView2.', [System.StringComparison]::OrdinalIgnoreCase) -and
            "$($_.Name)" -ine 'WebView2Loader.dll' -and -not (Test-TcpkIsFrameworkFile "$($_.Name)") })
        if ($cand.Count -gt 200) { $open.Add("programs and libraries in ${d}: the first 200 of $($cand.Count) read for browserExecutableFolder") }
        foreach ($f in @($cand | Select-Object -First 200)) {
            if (-not $managed.Contains($f.FullName)) { $managed.Add($f.FullName) }
        }
    }
    foreach ($lit in @(Get-TcpkWv2IlFolders -Paths $managed.ToArray() -Open $open)) {
        $img = Get-TcpkComProcessImage -Path $lit.File
        $isExe = ([System.IO.Path]::GetExtension($img) -ieq '.exe')
        $dir = [System.IO.Path]::GetDirectoryName($lit.File)
        $hs = @($img)
        if (-not $isExe) { $hs = @($lay.Hosts | Where-Object { (ConvertTo-TcpkLoaderKey ([System.IO.Path]::GetDirectoryName($_))) -eq (ConvertTo-TcpkLoaderKey $dir) }) }
        $r = Resolve-TcpkWv2Folder -Value $lit.Folder -BaseDir $dir
        if (-not (& $judge $r "browserExecutableFolder in $($lit.Site) ($([System.IO.Path]::GetFileName($lit.File)))")) { continue }
        foreach ($h in $hs) { & $addTie $r.Path $h "il:$([System.IO.Path]::GetFileName($lit.File))" ($isExe -and $r.State -eq 'local') }
        if (-not $hs.Count) { & $addTie $r.Path '' '' $false }
    }

    # HKLM policy values named after a host exe. A value for another name, or the AUMID of a packaged
    # app, is host state that this target does not use.
    if ($lay.Hosts.Count) {
        $pol = Get-TcpkWv2PolicyFolders
        if (-not $pol.Ok) { $open.Add("$($pol.Key) ($($pol.Error))") }
        $split = (@($pol.Entries | ForEach-Object { $_.View } | Select-Object -Unique).Count -gt 1)
        foreach ($e in @($pol.Entries)) {
            $hs = @($lay.Hosts | Where-Object { [System.IO.Path]::GetFileName($_) -ieq $e.Name })
            if (-not $hs.Count) { continue }
            $r = Resolve-TcpkWv2Folder -Value $e.Value -Expand:($e.Kind -eq 'ExpandString')
            if (-not (& $judge $r "policy value $($e.Name) under $($pol.Key)")) { continue }
            # A value in one registry view only reaches hosts of that bitness, which is not read here.
            $sure = ($r.State -eq 'local' -and -not $split -and -not "$($e.Value)".Contains('%'))
            foreach ($h in $hs) { & $addTie $r.Path $h "policy:$($e.Name)" $sure }
        }
    }

    # WEBVIEW2_BROWSER_EXECUTABLE_FOLDER in the environment of a service that runs a host.
    $asked = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($h in @($lay.Hosts)) {
        $l = Get-TcpkWv2HostLoader -Hosts @($h) -Root $root -Cache $cache
        foreach ($c in @($l.Contexts | Where-Object { $_ -and "$($_.Kind)" -eq 'service' -and "$($_.Name)" } | Select-Object -First 16)) {
            if (-not $asked.Add("$($c.Name)|$h")) { continue }
            $le = Get-TcpkLoaderEnvironment -ServiceName "$($c.Name)"
            if (-not $le.Ok) { $open.Add("environment of service $($c.Name)"); continue }
            $v = Get-TcpkLoaderEnvValue -LoaderEnv $le -Name 'WEBVIEW2_BROWSER_EXECUTABLE_FOLDER'
            if (-not $v -or "$($v.Source)" -ne 'service') { continue }
            $r = Resolve-TcpkWv2Folder -Value "$($v.Value)" -Expand -Identity "$($c.Class)" -LoaderEnv $le
            if (-not (& $judge $r "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER of service $($c.Name)")) { continue }
            # Whether the service control manager expands %VAR% in these values is not verified.
            & $addTie $r.Path $h "service-env:$($c.Name)" ($r.State -eq 'local' -and -not "$($v.Value)".Contains('%')) "$($c.Name)"
        }
    }

    # A program with two different folders: which one WebView2 takes is not established here.
    foreach ($f in @($folders.Values)) {
        foreach ($t in $f.Ties) {
            $hk = ConvertTo-TcpkLoaderKey $t.Host
            if ($configured.ContainsKey($hk) -and $configured[$hk].Count -gt 1) { $t.Sure = $false }
        }
    }
    # Runtimes shipped in the tree serve the hosts that have no folder of their own configured.
    foreach ($rt in @($lay.Runtimes)) {
        $k = ConvertTo-TcpkLoaderKey $rt
        & $addTie $rt '' '' $false
        foreach ($h in @($lay.Hosts)) {
            $hk = ConvertTo-TcpkLoaderKey $h
            if ($configured.ContainsKey($hk) -and -not $configured[$hk].Contains($k)) { continue }
            & $addTie $rt $h 'tree' $false '' $false
        }
    }

    # ---- what a standard user can do to each runtime folder ---------------------------------------
    $n = 0
    foreach ($f in @($folders.Values)) {
        if (++$n -gt $script:TcpkWv2RuntimeCap) { $open.Add("runtime folders: $($folders.Count) found, the first $($script:TcpkWv2RuntimeCap) measured"); break }
        $risk = Get-TcpkWv2RuntimeRisk -Dir $f.Dir
        if ($risk.Link) { $open.Add("$($f.Dir) leads to $($risk.Link), on a share: not opened"); continue }
        foreach ($u in @($risk.Unread)) { $open.Add("permissions of $u") }
        if (-not $risk.State) { continue }

        $ties = $f.Ties.ToArray()
        $sureCtx = New-Object 'System.Collections.Generic.List[object]'
        foreach ($t in @($ties | Where-Object { $_.Sure })) {
            $l = Get-TcpkWv2HostLoader -Hosts @($t.Host) -Root $root -Service $t.Service -Cache $cache
            # A context that rests on something not read (Unsure) gives no boundary.
            foreach ($c in @($l.Contexts)) { if ($c -and -not "$($c.Unsure)") { $sureCtx.Add($c) } }
        }
        $all = Get-TcpkWv2HostLoader -Hosts @($ties | ForEach-Object { $_.Host } | Select-Object -Unique) -Root $root -Cache $cache
        $sure = New-TcpkLoaderSummary -Contexts $sureCtx.ToArray() -HostToken $all.HostToken
        $owned = ($f.InTree -or @($ties | Where-Object { $_.Sure }).Count -gt 0)
        $stock = ''
        if ($risk.State -ne 'replaceable') {
            $need = 0x2
            if ((ConvertTo-TcpkLoaderKey $risk.Dir) -ne (ConvertTo-TcpkLoaderKey $f.Dir)) { $need = 0x4 }
            $stock = Get-TcpkStockAclNote -Dir $risk.Dir -Need $need
        }
        $g = Get-TcpkWv2Grade -Sure $sure -All $all -State $risk.State -Owned $owned -NoHost (-not $ties.Count) -Stock ([bool]$stock)

        $where = & $relDir $f.Dir
        $who = (@($risk.Grants | Select-Object -Unique | Select-Object -First 4) -join ', ')
        $src = @($ties | ForEach-Object { $_.How } | Select-Object -Unique)
        if ($f.InTree) { $src = @('tree') + @($src | Where-Object { $_ -ne 'tree' }) }
        $hostNames = @($ties | ForEach-Object { [System.IO.Path]::GetFileName($_.Host) } | Select-Object -Unique)
        $ev = New-Object 'System.Collections.Generic.List[string]'
        $item = 'file'
        if ($risk.State -ne 'replaceable') { $item = 'dir' }
        $ev.Add("item=$item")
        $ev.Add("state=$($risk.State)")
        $ev.Add("runtime=$($f.Dir)")
        $ev.Add("file=$($risk.File)")
        $ev.Add("plant-dir=$($risk.Dir)")
        if ($risk.State -eq 'missing' -and (ConvertTo-TcpkLoaderKey $risk.Dir) -ne (ConvertTo-TcpkLoaderKey $f.Dir)) { $ev.Add("creatable-under=$($risk.Dir)") }
        $ev.Add("writable-by=$(ConvertTo-TcpkEvidenceText $who)")
        if ($stock) { $ev.Add('acl=windows-default') }
        $ev.Add("source=$($src -join ',')")
        if ($hostNames.Count) { $ev.Add("host=$(ConvertTo-TcpkEvidenceText ($hostNames -join ','))") }
        foreach ($x in $g.Evidence) { $ev.Add($x) }

        $rule = 'wv2.runtime-redirect-plantable'
        if ($f.InTree) { $rule = 'wv2.fixed-version-writable' }
        $dim = 'wv2-runtime-write'
        $conf = $g.Confidence
        $how = "A standard user can replace $([System.IO.Path]::GetFileName($risk.File)) in it: $who."
        $title = "WebView2 runtime of the application can be replaced by a standard user: $where"
        if ($risk.State -eq 'missing') {
            $how = "The folder holds no msedgewebview2.exe, and a standard user can create it and the DLL beside it under $($risk.Dir): $who."
            $title = "WebView2 runtime folder configured for the application can be created by a standard user: $($f.Dir)"
        } elseif ($risk.State -eq 'folder-accepts-files') {
            # Adding a file beside the runtime is not replacing it. Which names msedgewebview2.exe and
            # the host look for in this folder is not read, so this is a lead.
            $rule = 'wv2.sideload-surface'; $dim = 'wv2-runtime-add'; $conf = 'Inferred'
            $how = "Its files are protected, but a standard user can add new files to it: $who. A DLL that msedgewebview2.exe loads by name and that is not in the folder would be taken from there; which names it looks for was not read (dllsearch.sideload-candidate looks at its imports)."
            $title = "WebView2 runtime folder accepts new files from a standard user: $where"
        } elseif (-not $f.InTree) {
            $title = "WebView2 runtime folder configured for the application can be replaced by a standard user: $($f.Dir)"
        }
        $tie = 'It is shipped in the audited tree.'
        if (-not $f.InTree) { $tie = "It is configured for the target's WebView2 program(s) $($hostNames -join ', ') ($(@($src) -join ', '))." }
        if (@($ties | Where-Object { $_.How -like 'il:*' -and -not $_.Sure }).Count -and @($ties | Where-Object { $_.How -like 'il:*' }).Count) {
            $tie += ' A folder given in a library, or as a relative path, is tied to the program beside it by assumption.'
        }
        $basis = 'established-footprint'
        if (-not $f.InTree -and @($ties | Where-Object { $_.How -like 'il:*' }).Count) { $basis = 'established-code' }
        New-TcpkFinding -Module 'static' -RuleId $rule -Severity $g.Severity -Confidence $conf `
            -Title $title -File $f.Dir `
            -Evidence ($ev.ToArray() -join '; ') `
            -Cwe @('CWE-427', 'CWE-732') -AttributionBasis $basis `
            -Subject $f.Dir -Dimension $dim -ObsValue "$($risk.State)" -Basis 'Measured' `
            -Description ("A WebView2 host loads EBWebView\<arch>\EmbeddedBrowserWebView.dll from its runtime folder into its own process and starts msedgewebview2.exe from it. $tie $how $($g.Note)$stock") `
            -Fix 'Let only administrators and SYSTEM write the runtime folder and every folder above it, or use the Evergreen runtime installed under Program Files.'
    }

    # ---- WEBVIEW2_BROWSER_EXECUTABLE_FOLDER in the machine environment: host state ----------------
    $m = Get-TcpkMachineEnvironment
    if (-not $m.Ok) { $open.Add("$($m.Key) ($($m.Error))") }
    else {
        $v = @($m.Vars | Where-Object { "$($_.Name)" -ieq 'WEBVIEW2_BROWSER_EXECUTABLE_FOLDER' } | Select-Object -Last 1)
        if ($v.Count) {
            $r = Resolve-TcpkWv2Folder -Value "$($v[0].Value)" -Expand -Identity 'system'
            if (& $judge $r 'WEBVIEW2_BROWSER_EXECUTABLE_FOLDER of the machine environment') {
                $risk = Get-TcpkWv2RuntimeRisk -Dir $r.Path
                foreach ($u in @($risk.Unread)) { $open.Add("permissions of $u") }
                if ($risk.Link) { $open.Add("$($r.Path) leads to $($risk.Link), on a share: not opened") }
                elseif ($risk.State -eq 'replaceable' -or $risk.State -eq 'missing') {
                    $sa = Resolve-TcpkHostStateBasis -ImagePath '' -TargetRoot $root -ActionableSeverity 'INFO' -Subject $m.Key
                    New-TcpkFinding -Module 'static' -RuleId 'wv2.runtime-env-redirect' -Severity 'INFO' -Confidence 'Confirmed' `
                        -Title "WebView2 runtime of every program on this host comes from a folder a standard user can write" -File $m.Key `
                        -Evidence "scope=machine; runtime=$($r.Path); state=$($risk.State); file=$($risk.File); plant-dir=$($risk.Dir); writable-by=$(ConvertTo-TcpkEvidenceText (@($risk.Grants) -join ', ')); read-on=scan-host" `
                        -Cwe @('CWE-427') -AttributionBasis $sa.Basis -Subject $r.Path -Dimension 'wv2-runtime-env' -ObsValue "$($risk.State)" -Basis 'Measured' `
                        -Description ("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER is set in the machine environment, so every WebView2 program on this host, the target's among them, takes its runtime from $($r.Path). " +
                            'A standard user can change or create the files there. This is the state of the host, not of the target.') `
                        -Fix 'Remove the variable, or let only administrators and SYSTEM write the folder it names.'
                }
            }
        }
    }

    # ---- data folders in the tree ------------------------------------------------------------------
    # Cookies, cache and local storage: an integrity and privacy matter between users. Whether the
    # embedded browser loads code from this folder is not claimed. The files are created by the
    # application, so they get what the folder hands down: Get-TcpkInheritedFileWriteGrants.
    if (@($lay.DataDirs).Count -gt $script:TcpkWv2RuntimeCap) { $open.Add("data folders: $(@($lay.DataDirs).Count) found, the first $($script:TcpkWv2RuntimeCap) measured") }
    foreach ($u in @($lay.DataDirs | Select-Object -First $script:TcpkWv2RuntimeCap)) {
        $eb = [System.IO.Path]::Combine($u, 'EBWebView')
        $g = Get-TcpkInheritedFileWriteGrants -Path $eb
        if (-not $g.Ok) { $open.Add("permissions of $eb"); continue }
        if (-not @($g.Grants).Count) { continue }
        $who = (@($g.Grants | Select-Object -Unique | Select-Object -First 4) -join ', ')
        New-TcpkFinding -Module 'static' -RuleId 'wv2.user-data-writable' -Severity 'MEDIUM' -Confidence 'Confirmed' `
            -Title "WebView2 data folder of the application: standard users can overwrite its files: $(& $relDir $u)" `
            -File $u -Evidence "item=dir; data-dir=$u; inherited-write=$(ConvertTo-TcpkEvidenceText $who)" `
            -Cwe @('CWE-732') -AttributionBasis 'established-footprint' `
            -Subject $u -Dimension 'wv2-user-data-write' -ObsValue 'writable' -Basis 'Measured' `
            -Description ("The WebView2 data folder of the application (cookies, cache, local storage of the embedded browser) hands write access to its files down to a group of ordinary users: $who. " +
                'Another local user can change what one user stores there.') `
            -Fix 'Give each user a data folder in their own profile (the userDataFolder argument), or let only the owning user and SYSTEM write this one.'
    }

    if ($open.Count) {
        $u = @($open | Select-Object -Unique)
        New-TcpkFinding -Module 'static' -RuleId 'wv2.not-evaluated' -Severity 'INFO' -Confidence 'Skipped' `
            -Title "WebView2 runtime check: $($u.Count) item(s) not read or not judged" `
            -File $root -Evidence "count=$($u.Count); $(ConvertTo-TcpkEvidenceText (@($u | Select-Object -First 5) -join '; '))" `
            -Subject $root -Dimension 'wv2-not-evaluated' -ObsValue "$($u.Count)" -Basis 'Measured' `
            -Description 'These permissions, registry values, environments or folders could not be read, or name a place that is not judged (a share, a value that does not resolve). This is not a clean result.' `
            -Fix 'Run the scan elevated, and look at a folder on a share where it is.'
    }
}
