function Test-TcpkComHostContext {
<#
.SYNOPSIS
    DLLs of the audited application that WMI, COM+ or the management console loads under another
    account, when a standard user can replace or create the file.

.DESCRIPTION
    An in-process COM class runs in whatever process asks for it. Three kinds of registration name a
    process that is not the user's own:

      WMI provider   __Win32Provider names the class, and HostingModel the account of the
                     WmiPrvSE.exe that loads it: LocalSystem, NetworkService or LocalService.
                     comhost.wmi-provider-plantable
      COM+           A component of a COM+ server application runs in dllhost.exe under the identity
                     of the application. comhost.complus-plantable
      MMC snap-in    mmc.exe loads it when a console that contains it is opened, with an
                     administrator's token when an administrator does. comhost.snapin-plantable

    The check asks one question about each such file inside -Path: can a standard user overwrite it,
    remove it and create another, or create it when it is missing. Files outside -Path are not
    reported.

    WHAT IS MEASURED. The class registration in HKLM (both registry views), the hosting model, the
    COM+ identity, and the permissions of the file and its directory by SID and access mask.

    SEVERITY
      comhost.wmi-provider-plantable  HIGH. Confirmed with boundary=true in Evidence when every fact
      comhost.complus-plantable       above was read. Inferred without it when one is open; Evidence
                                      names it in unverified=.
      comhost.snapin-plantable        MEDIUM, Inferred. Nobody may ever open a console with the
                                      snap-in, and the check does not look for one.
      comhost.not-evaluated           INFO. Registrations and permissions that could not be read.

    DEFAULT PERMISSIONS. Windows lets standard users create files below ProgramData and folders in a
    volume root. A registered DLL that is missing there is reported, because the user decides what the
    account runs, with acl=windows-default in Evidence. A DLL that exists there is protected by those
    permissions and is not reported.

    NOT REPORTED HERE
      * A protected DLL in a directory that accepts new files. The process is not known to search
        that directory for what the DLL imports; Test-TcpkPhantomDlls and Test-TcpkDllSideload report
        such imports as leads.
      * COM servers with an identity in their AppID (RunAs, LocalService, DLL surrogate):
        Test-TcpkComPrivilegeEscalation.
      * The ServiceDll of a shared service: Test-TcpkServiceDll.

    LIMITS
      * Providers with the hosting model SelfHost or Decoupled run in a process of their own. They are
        left out: that process is a service or a program other checks look at.
      * A COM+ application that runs as the interactive user crosses no boundary and is left out.
      * Windows Search filters and protocol handlers are not looked at.
      * A standard user cannot open every WMI namespace. Run elevated for a complete list.

    Reads only. On a host that is not Windows the cmdlet warns and returns nothing.

.PARAMETER Path
    Install directory of the application, or one DLL.

.EXAMPLE
    Test-TcpkComHostContext -Path 'C:\Program Files\Vendor\App'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkComHostContext')) { return }
    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $root = $item.FullName
    $only = ''
    if (-not $item.PSIsContainer) { $root = $item.DirectoryName; $only = ConvertTo-TcpkLoaderKey $item.FullName }

    $com = Get-TcpkTargetComHosts -Root $root
    $open = New-Object 'System.Collections.Generic.List[string]'
    foreach ($u in @($com.Unread)) { if ($u) { $open.Add("$u") } }

    $kinds = @{
        'wmi'  = @{ Rule = 'comhost.wmi-provider-plantable'; What = 'WMI provider'; Dim = 'comhost-wmi-file'
                    Text = 'WMI loads the DLL into WmiPrvSE.exe when somebody uses a class of the provider. Any user the namespace lets in can do that; its permissions were not read.' }
        'com+' = @{ Rule = 'comhost.complus-plantable'; What = 'COM+ component'; Dim = 'comhost-complus-file'
                    Text = 'COM+ loads the DLL into dllhost.exe when somebody activates the component. Who may do that was not read.' }
        'mmc'  = @{ Rule = 'comhost.snapin-plantable'; What = 'MMC snap-in'; Dim = 'comhost-snapin-file'
                    Text = 'mmc.exe loads the DLL when a console that contains the snap-in is opened. It runs with an administrator token when an administrator opens it. Whether anybody does was not established.' }
    }

    # One entry per file and kind: the same DLL often serves several providers or components.
    $files = [ordered]@{}
    foreach ($h in @($com.Hosts)) {
        if (-not $h -or -not $kinds.ContainsKey("$($h.Kind)")) { continue }
        $k = ConvertTo-TcpkLoaderKey $h.Path
        if (-not $k -or ($only -and $k -ne $only)) { continue }
        $fk = "$($h.Kind)|$k"
        if (-not $files.Contains($fk)) { $files[$fk] = [pscustomobject]@{ Path = $h.Path; Kind = "$($h.Kind)"; Hosts = (New-Object 'System.Collections.Generic.List[object]') } }
        $files[$fk].Hosts.Add($h)
    }

    $rank = @{ 'system' = 3; 'service-account' = 2; 'elevated' = 1 }
    foreach ($fk in @($files.Keys)) {
        $e = $files[$fk]
        $spec = $kinds[$e.Kind]
        # A share is classified by its path and never opened.
        if ("$($e.Hosts[0].Status)" -ne 'resolved') { $open.Add("$($e.Path) ($($e.Hosts[0].Status), not opened)"); continue }
        if (Get-TcpkServiceDllRemoteLink -Path $e.Path) { $open.Add("$($e.Path) (a link to a share, not opened)"); continue }
        $risk = Get-TcpkStartedFileRisk -Path $e.Path
        if (-not $risk.State) {
            if ($risk.Unread) { $open.Add("permissions of $($risk.Unread) ($($spec.What) $($e.Hosts[0].Name))") }
            continue
        }

        # The registrations with every fact read decide, when there are any.
        $sure = @($e.Hosts | Where-Object { -not $_.Unsure })
        $use = $sure
        if (-not $use.Count) { $use = @($e.Hosts.ToArray()) }
        $use = @($use | Sort-Object -Property @{ Expression = { [int]$rank["$($_.Class)"] }; Descending = $true }, Name)
        $ctx = @($use | Select-Object -First 5 | ForEach-Object { New-TcpkLoaderContext -Kind $_.Kind -Name $_.Name -Account $_.Account -Class $_.Class -HostImage $_.HostImage -Unsure $_.Unsure })
        $ldr = Get-TcpkLoaderContextSummary -Contexts $ctx
        $top = $use[0]

        $sev = 'HIGH'
        if ($ldr.Class -eq 'elevated') { $sev = 'MEDIUM' }
        $b = Resolve-TcpkHostStateBasis -ImagePath $e.Path -TargetRoot $root -MatchDetail "$($spec.What) $($top.Name)" -ActionableSeverity $sev
        $conf = 'Inferred'
        $obs = 'Inferred'
        if ($sure.Count) { $conf = 'Confirmed'; $obs = 'Measured' }
        $boundary = ($sure.Count -gt 0 -and $b.Established)

        $leaf = Get-TcpkWinPathLeaf $e.Path
        $dir = Get-TcpkWinPathDir $e.Path
        $who = (@($risk.Grants | Select-Object -Unique) -join ', ')
        $ev = New-Object 'System.Collections.Generic.List[string]'
        $ev.Add('item=file')
        $ev.Add("file=$($risk.State)")
        $ev.Add("writable-by=$(ConvertTo-TcpkEvidenceText $who)")
        # Permissions Windows sets in that place itself are named, as in Test-TcpkServiceDll.
        $stock = ''
        if ($risk.State -eq 'missing') {
            $need = 0x2
            if ((ConvertTo-TcpkLoaderKey $risk.Dir) -ne (ConvertTo-TcpkLoaderKey $dir)) { $need = 0x4; $ev.Add("creatable-under=$(ConvertTo-TcpkEvidenceText $risk.Dir)") }
            $recs = @(Resolve-TcpkFileReplace -DirAces @((Get-TcpkFileAceList -Path $risk.Dir).Aces))
            $stock = Get-TcpkServiceDllDefaultAclNote -Dir $risk.Dir -Records $recs -Need $need
            if ($stock) { $ev.Add('acl=windows-default') }
        }
        $ev.Add("clsid=$($top.Clsid)")
        if ($top.Detail) { $ev.Add("$($top.Detail)") }
        $ev.Add("registrations=$($use.Count)")
        $ev.Add("loader=$($ldr.Token)")
        $ev.Add("loader-class=$($ldr.Class)")
        $ev.Add("loader-host=com:$($com.State)")
        $gaps = @($use | ForEach-Object { "$($_.Unsure)".Split([char]',') } | Where-Object { $_ } | Select-Object -Unique)
        if ($gaps.Count) { $ev.Add("unverified=$($gaps -join ',')") }
        if ($boundary) { $ev.Add("plant-dir=$(ConvertTo-TcpkEvidenceText $dir)"); $ev.Add('boundary=true') }

        $state = "A standard user can replace ${leaf}: $who."
        $title = "$($spec.What) DLL can be replaced by a standard user: $leaf"
        if ($risk.State -eq 'missing') {
            $state = "The registered file does not exist, and a standard user can create it under $($risk.Dir): $who."
            $title = "$($spec.What) DLL is missing and a standard user can create it: $leaf"
        }
        $runs = "The process runs as $($top.Account), so the code of whoever wrote the file runs with that account."
        if ($ldr.Class -eq 'elevated') { $runs = 'The code of whoever wrote the file then runs with that token.' }
        $tail = ''
        if ($gaps.Count) { $tail = " Not established: $($gaps -join ', '). Confirm with a load trace of the process." }
        New-TcpkFinding -Module 'os' -RuleId $spec.Rule -Severity $b.Severity -Confidence $conf `
            -Title $title -File $e.Path -Evidence ($ev.ToArray() -join '; ') -Cwe @('CWE-732', 'CWE-427') `
            -Description "$($e.Path) is registered as $($spec.What) '$($top.Name)'. $($spec.Text) $state $runs$stock$tail" `
            -Fix 'Install the DLL in a directory only administrators can write (Program Files), and remove write access for standard users from the file and its directory. Remove the registration when the component is gone.' `
            -AttributionBasis $b.Basis -Subject $e.Path -Dimension $spec.Dim -ObsValue $risk.State -Basis $obs
    }

    if ($open.Count) {
        $items = @($open.ToArray() | Select-Object -Unique)
        $txt = @($items | Select-Object -First 20 | ForEach-Object { ConvertTo-TcpkEvidenceText $_ }) -join '; '
        if ($items.Count -gt 20) { $txt = "$txt; (+$($items.Count - 20) more)"; foreach ($x in $items) { Write-Verbose "Test-TcpkComHostContext: not evaluated: $x" } }
        New-TcpkFinding -Module 'os' -RuleId 'comhost.not-evaluated' -Severity 'INFO' -Confidence 'Skipped' `
            -Title 'DLLs loaded by WMI, COM+ or MMC: not everything could be evaluated' `
            -File $root -Evidence "not evaluated ($($items.Count)): $txt" `
            -Description 'These registrations or permissions were not read, so nothing is known about the files behind them. That is not a clean result. A file on a share is never opened. Run the check from an elevated 64-bit PowerShell on the machine the application is installed on.' `
            -Subject $root -Dimension 'comhost-coverage' -ObsValue 'not-evaluated'
    }
}
