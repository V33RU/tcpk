function Test-TcpkComHijack {
<#
.SYNOPSIS
    COM classes of the target whose server a standard user can replace, create or redirect.

.DESCRIPTION
    Reads machine-wide COM registrations (HKLM\SOFTWARE\Classes\CLSID, 64-bit and 32-bit view,
    values unexpanded) and asks for each class of the target who can change the code that an
    activation runs.

    A class is examined when
      * its server file is under -Path, or is a System32 file identical to one the target ships
      * managed code of the target activates it (GetTypeFromCLSID with a literal, or 'new' of a
        [ComImport] class) or declares it
      * its GUID is written as text in a file of the target. That is a name match, so such a class
        is only counted unless one of the first two also holds.

    Rules:
      comhijack.server-writable             the server file exists and a standard user can overwrite
                                            it, or delete it and create another in its place
      comhijack.server-missing-plantable    the server file is missing and a standard user can
                                            create it
      comhijack.managed-assembly-plantable  the same for the assembly a .NET class names in CodeBase
      comhijack.key-writable                a standard user can change the registration itself
      comhijack.search-path-plantable       the server is a bare file name, and a standard user can
                                            create that file in a directory the activating program
                                            searches. Graded like a missing import, see
                                            Test-TcpkPhantomDlls
      comhijack.network-path                the server is on a share, a WebDAV host or a mapped
                                            drive. Nothing on it is opened.
      comhijack.per-user-plantable          the class has no entry in HKCU, where a user's own
                                            registration wins over the machine's
      comhijack.server-missing              server missing, ACL not readable
      comhijack.unread                      keys, ACLs or searches that could not be read
      comhijack.server-missing-census       one record: what was examined and not reported, by reason

    Severity follows who runs the server. InprocServer32 and InprocHandler32 load into every process
    that activates the class, of any user: HIGH. LocalServer32 starts a program as the activating
    user: MEDIUM, or HIGH when the AppID has a RunAs account. With an AppID LocalService value COM
    starts that service and not LocalServer32, so the value is only counted. boundary=true is set
    when the account was measured: a RunAs account, or a service, task or elevated program of the
    target whose code activates the class.

    A per-user registration only reaches programs of the same user, and COM ignores it in a process
    above medium integrity. It is persistence and not a way to more rights: LOW, or INFO when every
    program that activates the class is a service or always elevated, or no such program was found.

    Findings are about the target only. A missing server that belongs to another product is counted
    and not reported.

    MITRE ATT&CK T1546.015 (Component Object Model Hijacking).

.PARAMETER Path
    File or directory to scan.

.PARAMETER NameLike
    Not used. Classes are tied to the target by path or by its code, not by name. Kept so existing
    calls work.

.EXAMPLE
    Test-TcpkComHijack -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [string[]]$NameLike
    )

    if (-not (Assert-TcpkWindows 'Test-TcpkComHijack')) { return }
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $root = Get-TcpkLoadPointRoot -Path $Path
    Clear-TcpkDllResolveCache
    Clear-TcpkTreeTwinCache

    $hits = New-Object 'System.Collections.Generic.List[object]'
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $census = [ordered]@{}
    $identities = @{}
    $keyGrants = @{}

    function _Unread([string[]]$What) { foreach ($w in $What) { if ($w -and -not $unread.Contains($w)) { $unread.Add($w) } } }

    function _Census([string]$Reason, [string]$Detail) {
        if (-not $census.Contains($Reason)) { $census[$Reason] = New-Object 'System.Collections.Generic.List[string]' }
        if (-not $census[$Reason].Contains($Detail)) { $census[$Reason].Add($Detail) }
    }

    function _By($Activations) {
        $l = @($Activations | Where-Object { $_ })
        if (-not $l.Count) { return 'activated-by=not-found' }
        $t = @($l | Select-Object -First 3 | ForEach-Object { ConvertTo-TcpkEvidenceText "$($_.Name) ($($_.Basis): $($_.Site))" -Max 160 }) -join ', '
        if ($l.Count -gt 3) { $t = "$t and $($l.Count - 3) more" }
        return "activated-by=$t"
    }

    function _ServerEvidence($Server) {
        "server=$($Server.SubKey); view=$($Server.Views -join ','); value=$(ConvertTo-TcpkEvidenceText $Server.Raw)"
    }

    function _Identity($Class, $Server) {
        # Per class, because the loader token names the class. Several classes can share an AppID.
        $k = "$($Class.Clsid)|$($Server.AppId)"
        if (-not $identities.ContainsKey($k)) { $identities[$k] = Get-TcpkComLaunchIdentity -Clsid $Class.Clsid -AppId $Server.AppId }
        _Unread $identities[$k].Unread
        return $identities[$k]
    }

    # Who the activating programs run as. Without the services, tasks and COM registrations a program
    # counts as one the user starts, so a list that was not read is named.
    function _Context($Activations) {
        $l = @($Activations | Where-Object { $_ })
        $r = Get-TcpkComActivationContext -Activations $l -Root $root
        if ($l.Count -and -not (Test-TcpkLoaderLookupComplete -Loader $r)) { _Unread "list of services, tasks or COM registrations that start the target ($($r.HostToken))" }
        return $r
    }

    # Where the server is: adds Link (the share a local path leads to), InTree and Basis. A path that
    # leaves the machine through a link is treated as a network path from here on and never opened.
    function _Locate($Server) {
        $t = $Server.Target
        $link = $null
        $t.Path = ConvertFrom-TcpkComShortRoot -Path $t.Path -ShortRoot $terms.ShortRoot -Root $root
        if ($t.Status -eq 'resolved' -and $t.Detail -ne 'missing-drive') {
            $link = Get-TcpkServiceDllRemoteLink -Path $t.Path
            if ($link) { $t.Status = 'network'; $t.Detail = $link.Locality }
        }
        $bits = '64'
        if ($Server.Views -notcontains '64') { $bits = '32' }
        $b = Resolve-TcpkLoadPointBasis -Target $t -Root $root -Bitness $bits
        $Server | Add-Member -NotePropertyMembers @{ Link = $link; InTree = $b.Established; Basis = $b.Basis }
    }

    function _Hit([string]$Rule, $Class, $Grade, [string]$Object, [string]$Title, [string[]]$Evidence, [string]$Description, [string]$Basis, [string]$Dimension, [string]$Value, [string]$File) {
        if (-not $File) { $File = $Object }
        $hits.Add([pscustomobject]@{
            Rule = $Rule; Clsid = $Class.Clsid; Object = $Object; Severity = $Grade.Severity; Confidence = $Grade.Confidence; Boundary = $Grade.Boundary
            Title = $Title; Evidence = $Evidence; Description = $Description; Basis = $Basis; Dimension = $Dimension; Value = $Value; File = $File
        })
    }

    # Evidence shared by every graded hit.
    function _GradeEvidence($Grade, [string]$PlantDir) {
        "loader=$($Grade.Loader)"
        "loader-class=$($Grade.LoaderClass)"
        if ($PlantDir) { "plant-dir=$PlantDir" }
        if ($Grade.Boundary) { 'boundary=true' }
        if ($Grade.Gaps.Count) { "not-verified=$($Grade.Gaps -join ',')" }
    }

    # A server of the target, by full path on a local disk: can a standard user supply the file?
    function _ServerFile($Class, $Server, $Activations) {
        $t = $Server.Target
        $what = "$($Class.Clsid) $($Server.SubKey) -> $($t.Path)"
        $state = Get-TcpkServiceDllFileState -Path $t.Path
        if (-not $Server.InTree) {
            if ($state -eq 'missing') { _Census 'server missing, and not a file of the target' $what }
            return
        }
        if ($state -eq 'unreadable') { _Unread "file $($t.Path)"; return }
        if ($state -eq 'directory') { _Census 'server path is a directory' $what; return }

        $g = Get-TcpkLoadTargetGrants -Target $t
        if (-not $g.How) {
            if ($g.AclOk) {
                if ($g.State -eq 'absent') { _Census 'server of the target missing, and a standard user cannot create it' $what }
            } elseif ($g.State -eq 'absent') {
                _Hit 'comhijack.server-missing' $Class $skipped $t.Path "COM server file missing, ACL not readable: $($t.Path)" `
                    @((_ServerEvidence $Server), 'state=missing', 'the ACL that decides who can create it could not be read') '' $Server.Basis 'com-server-file' 'not-read'
            } else { _Unread "ACL of $($t.Path)" }
            return
        }

        $ctx = _Context $Activations
        $grade = Get-TcpkComServerGrade -Server $Server -Context $ctx -Identity (_Identity $Class $Server)
        $rule = 'comhijack.server-writable'
        $title = "A standard user can replace a COM server: $($t.Path)"
        if ($g.How -eq 'create') {
            $rule = 'comhijack.server-missing-plantable'
            $title = "COM server file is missing and a standard user can create it: $($t.Path)"
            if ($Server.Managed) {
                $rule = 'comhijack.managed-assembly-plantable'
                $title = "Assembly of a .NET COM class is missing and a standard user can create it: $($t.Path)"
            }
        }
        $ev = @((_ServerEvidence $Server), "state=$($g.State)", "how=$($g.How)", "item=$($g.Item)", "object=$($g.Object)", "grants=$(ConvertTo-TcpkEvidenceText ($g.Grants -join ', '))")
        $ev += @(_GradeEvidence $grade (Get-TcpkWinPathDir $t.Path))
        $ev += _By $Activations
        _Hit $rule $Class $grade $t.Path $title $ev "$(Format-TcpkLoadTargetHow $g) $($grade.Who)" $Server.Basis 'com-server-file' $g.How
    }

    # A server that is not on this machine.
    function _NetworkServer($Class, $Server, $Activations) {
        $t = $Server.Target
        $where = $t.Path
        if ($Server.Link) { $where = $Server.Link.Path }
        $loc = Get-TcpkPathLocality -Path $where
        $what = "$($Class.Clsid) $($Server.SubKey) -> $where"
        if (@('SYSVOL', 'NETLOGON') -contains "$($loc.Share)") { _Census 'server on a domain controller share' $what; return }
        if (-not $Server.InTree -and -not @($Activations).Count) { _Census 'server on a network path, class only named as text' $what; return }
        $basis = $Server.Basis
        if (-not $Server.InTree) { $basis = 'established-code' }
        $grade = [pscustomobject]@{ Severity = 'MEDIUM'; Confidence = 'Inferred'; Boundary = $false }
        $ev = @((_ServerEvidence $Server), "remote=$where", "locality=$($loc.Class)", "host=$($loc.Server)", "share=$($loc.Share)", 'acl=not-read', 'not-verified=server-control', (_By $Activations))
        _Hit 'comhijack.network-path' $Class $grade $where "COM server is loaded from a network path: $where" $ev '' $basis 'com-network-path' "$($loc.Class)"
    }

    # InprocServer32 with a bare file name. CoLoadLibrary documents that the name is used the way
    # LoadLibrary uses it, so the search order of the activating program decides, and without that
    # program there is no directory to judge.
    function _BareServer($Class, $Server, $Activations) {
        $name = Get-TcpkWinPathLeaf $Server.Target.Path
        $what = "$($Class.Clsid) $($Server.SubKey) = $name"
        if ($Server.SubKey -eq 'LocalServer32') { _Census 'LocalServer32 names a program without a path' $what; return }
        if (-not @($Activations).Count) { _Census 'server is a bare file name, activating program not known' $what; return }
        $any = $false
        $null = _Context $Activations
        foreach ($a in $Activations) {
            $app = Get-TcpkImporterAppDirInfo -ImporterPath $a.Process -Root $root
            $bits = $a.Bitness
            if (-not $bits) { $bits = $Server.Views[0] }
            $v = Resolve-TcpkDllPlantability -Name $name -LoadKind 'delay' -ImporterPath $a.Process -AppDir $app.Dir -ImporterInfo ([pscustomobject]@{ IsPE32Plus = ($bits -eq '64') })
            if ($v.Verdict -ne 'app-dir-lead' -and $v.Verdict -ne 'phantom-lead') { continue }
            $c = Get-TcpkDllPlantContext -Verdict $v -ImporterPath $a.Process -Root $root
            if (-not $c.Evaluated) { _Unread "ACL of $($v.LoadDir)" }
            # A writable PATH directory alone is a property of this machine, so it counts only for a
            # program that runs with more rights. The folder of a DLL that a Windows process hosts is
            # not in this search.
            if (-not $c.PathBoundary -and ($c.HostedDir -or (-not $c.Writable -and -not $c.NamedUser))) { continue }
            $any = $true
            $gaps = @()
            if ($a.Basis -ne 'activated') { $gaps += 'activation' }
            if (-not $app.Known) { $gaps += 'application-directory' }
            if ($v.Confidence -ne 'Confirmed') { $gaps += 'search-order' }
            $grade = [pscustomobject]@{ Severity = $c.Severity; Confidence = $c.Confidence; Boundary = ($c.Boundary -and -not $gaps.Count) }
            if ($gaps.Count) { $grade.Confidence = 'Inferred' }
            $ev = @((_ServerEvidence $Server), "name=$name", "importer=$($a.Process)", "load-dir=$($v.LoadDir)", "reason=$($v.Reason)")
            $ev += @($c.Evidence | Where-Object { $grade.Boundary -or $_ -ne 'boundary=true' })
            if ($gaps.Count) { $ev += "not-verified=$($gaps -join ',')" }
            $ev += _By $a
            _Hit 'comhijack.search-path-plantable' $Class $grade "$($a.Process)|$name" "COM server $name is searched for in a directory a standard user can write: $($a.Name)" `
                $ev "$($v.ReasonText). $($c.Note)" 'established-code' 'com-server-search' "$($v.Class)" $a.Process
        }
        if (-not $any) { _Census 'server is a bare file name, no searched directory is writable' $what }
    }

    # One registration key. Its ACL is read once, however many classes share it.
    function _Key($Class, [string]$Key, [string]$View, [string]$Need, $Grade, [string]$Title, [string]$Text, [string]$Basis) {
        $id = "$Key|$View|$Need".ToLowerInvariant()
        if (-not $keyGrants.ContainsKey($id)) { $keyGrants[$id] = Get-TcpkKeyWriteGrants -Key $Key -View $View -Need $Need }
        $g = $keyGrants[$id]
        if (-not $g.Ok) { _Unread "ACL of $Key, $View-bit view ($($g.Error))"; return }
        # The key is not there (an AppID that was never registered): the answer is about its parent, which Windows owns.
        if (-not $g.AnchorIsKey -or -not $g.Grants.Count) { return }
        $ev = @("key=$Key", "view=$View", 'item=key', "need=$Need", "grants=$(ConvertTo-TcpkEvidenceText ($g.Grants -join ', '))") + @(_GradeEvidence $Grade '')
        _Hit 'comhijack.key-writable' $Class $Grade "$Key|$View" "$Title`: $Key" $ev $Text $Basis 'com-key-write' "$($g.Grants -join ', ')" $Key
    }

    # The registration of a class of the target. The keys above it belong to Windows and are not asked about.
    function _Keys($Class, $Activations) {
        foreach ($s in @($Class.Servers | Where-Object { $_.InTree })) {
            $id = $null
            if ($s.SubKey -eq 'LocalServer32') { $id = _Identity $Class $s; if ($id.Kind -eq 'service') { continue } }
            foreach ($v in $s.Views) {
                $ctx = _Context @(Select-TcpkComActivations $Activations @($v))
                # The key decides which file is used, so what is uncertain about the present file does not matter.
                $plain = [pscustomobject]@{ SubKey = $s.SubKey; Views = @($v); Raw = ''; StrongNamed = $false; Target = [pscustomobject]@{ ExpansionUnverified = $false } }
                $grade = Get-TcpkComServerGrade -Server $plain -Context $ctx -Identity $id
                foreach ($k in @(@("$($Class.Key)\$($s.SubKey)", $s.Key) | Select-Object -Unique)) {
                    _Key $Class $k $v 'SetValue' $grade 'A standard user can change which file a COM class loads' `
                        "A standard user can write this key and so name another file as the server, whatever the permissions of the present one. $($grade.Who)" $s.Basis
                }
            }
        }
        $basis = @($Class.Servers | Where-Object { $_.InTree })[0].Basis
        $lead = { param([string]$Gap) [pscustomobject]@{ Severity = 'MEDIUM'; Confidence = 'Inferred'; Boundary = $false; Loader = 'not-established'; LoaderClass = 'none-found'; Gaps = @($Gap) } }
        foreach ($v in $Class.Views) {
            if ($Class.SubKeys[$v].Contains('InprocServer32')) { continue }
            _Key $Class $Class.Key $v 'CreateSubKey' (& $lead 'in-process-activation') 'A standard user can add a server to a COM class' `
                'The class has no InprocServer32 key and a standard user can create one. A program that accepts an in-process server for this class then loads the DLL named there. Whether a program asks for one was not measured, so this is a lead.' $basis
        }
        # HKLM\SOFTWARE\Classes\AppID is one key for both views (documented for Windows 7 and later).
        foreach ($a in @($Class.AppIds.Values | Where-Object { $_ } | Select-Object -Unique)) {
            _Key $Class "HKLM\SOFTWARE\Classes\AppID\$a" $index.Views[0] 'SetValue' (& $lead 'effect-of-appid-values') 'A standard user can change the AppID of a COM class' `
                'The AppID decides which account runs the server, which service is started for it and who may launch it. A standard user can write this key. Which of those changes takes effect for this class was not measured, so this is a lead.' $basis
        }
    }

    # HKCU\Software\Classes wins over HKLM for programs of that user. The program reads the view of
    # its own bitness, whether or not the machine-wide class is in that view.
    function _PerUser($Class, $Activations) {
        $c = $Class.Clsid
        $inTree = @($Class.Servers | Where-Object { $_.InTree })
        if (-not $inTree.Count -and -not @($Activations).Count) {
            if ($named.Contains($c)) { _Census 'class only named as text in a file of the target' $c }
            return
        }
        if ($manifest.Set.Contains($c)) { _Census 'class supplied by a manifest of the target, the registry is not used' $c; return }
        $views = @($Activations | Where-Object { $_.Bitness } | ForEach-Object { $_.Bitness } | Select-Object -Unique)
        if (-not $views.Count -or @($Activations | Where-Object { -not $_.Bitness }).Count) { $views = @(@($views) + @($Class.Views) | Select-Object -Unique) }
        $free = @($views | Where-Object { $null -ne $index.HKCU[$_] -and -not $index.HKCU[$_].Contains($c) })
        if (-not $free.Count) {
            if (@($views | Where-Object { $null -ne $index.HKCU[$_] }).Count) { _Census 'class already registered in HKCU of the scanning user' $c }
            return
        }
        $ctx = _Context $Activations
        $grade = [pscustomobject]@{ Severity = 'LOW'; Confidence = 'Inferred'; Boundary = $false }
        if (@($Activations | Where-Object { $_.Basis -eq 'activated' }).Count) { $grade.Confidence = 'Confirmed' }
        $why = 'Programs of this user that activate the class load the DLL named there. That is the same user, so it is a way to stay on the machine and not a way to more rights.'
        if (-not $ctx.ReadsPerUser) {
            $grade.Severity = 'INFO'
            $why = 'Every program of the target that activates the class is a service or always elevated. Those do not read the classes of a standard user, so nothing was found that such an entry reaches.'
        } elseif (-not @($Activations).Count) {
            # True of every machine-wide class on every Windows machine.
            $grade.Severity = 'INFO'
            $why = 'No program of the target that activates the class was found, so nothing was found that such an entry reaches.'
        }
        $basis = 'established-code'
        if ($inTree.Count) { $basis = $inTree[0].Basis }
        $ev = @("hklm-view=$($Class.Views -join ',')", "hkcu-free-view=$($free -join ',')", "hive=HKCU of $(Get-TcpkCurrentUserSid)")
        $ev += @($Class.Servers | Select-Object -First 2 | ForEach-Object { _ServerEvidence $_ })
        $ev += @("loader=$($ctx.Token)", "loader-class=$($ctx.Class)", (_By $Activations))
        if (@($Activations).Count) { $ev += "loader-host=$($ctx.HostToken)" }
        $file = $Path
        if (@($Activations).Count) { $file = @($Activations)[0].Image } elseif ($inTree.Count) { $file = $inTree[0].Target.Path }
        _Hit 'comhijack.per-user-plantable' $Class $grade $c "COM class can be redirected in HKCU: $c" $ev $why $basis 'com-per-user-shadow' 'hkcu-free' $file
    }

    # --- collect ---------------------------------------------------------------------------------
    $skipped = [pscustomobject]@{ Severity = 'INFO'; Confidence = 'Skipped'; Boundary = $false }
    $index = Get-TcpkComClassIndex
    _Unread $index.Unread
    $acts = Get-TcpkComActivations -Path $Path
    $terms = Get-TcpkComRootTerms -Root $root
    $byPath = Find-TcpkComClassIds -Hive 'HKLM' -Views $index.Views -Terms $terms.Terms -Needles $terms.Needles
    _Unread $byPath.Unread
    $known = Get-TcpkComIndexSet -Index $index
    # A view that was not listed may still let a single class be read.
    $blind = @($index.Views | Where-Object { $null -eq $index.HKLM[$_] }).Count
    $ids = New-Object System.Collections.Specialized.OrderedDictionary
    foreach ($id in $byPath.Ids) { $ids[$id] = $true }
    foreach ($id in $acts.Keys) { if ($blind -or $known.Contains($id)) { $ids[$id] = $true } }
    $text = @(Get-TcpkComTextClsids -Path $Path -Root $root -Known $known)
    foreach ($id in $text) { $ids[$id] = $true }
    # Classes a file of the target names. The others were found by the name of the install directory.
    $named = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($id in @($acts.Keys) + $text) { [void]$named.Add($id) }

    # Each of the two loops over the classes has its own time limit. Servers found by path come first.
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $late = 0
    $classes = @(foreach ($id in @($ids.Keys)) {
        if ($clock.Elapsed.TotalSeconds -ge $script:TcpkComClassSeconds) { $late++; continue }
        $c = Get-TcpkComClass -Clsid $id
        _Unread $c.Unread
        if (-not $c.Views.Count) { continue }
        foreach ($s in $c.Servers) { _Locate $s }
        # Another product with a directory of the same name.
        if (-not $named.Contains($id) -and -not @($c.Servers | Where-Object { $_.InTree -or $_.Target.Status -eq 'unresolved' }).Count) { continue }
        $c
    })
    $own = @($classes | Where-Object { @($_.Servers | Where-Object { $_.InTree }).Count })
    $native = Get-TcpkComNativeReferences -Path $Path -Clsids @($own | ForEach-Object { $_.Clsid })
    $manifest = [pscustomobject]@{ Set = @() }
    if ($own.Count -or @($classes | Where-Object { $acts.Contains($_.Clsid) }).Count) { $manifest.Set = Get-TcpkComManifestClasses -Root $root }

    # --- judge -----------------------------------------------------------------------------------
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    foreach ($c in $classes) {
        if ($clock.Elapsed.TotalSeconds -ge $script:TcpkComClassSeconds) { $late++; continue }
        $il = @(if ($acts.Contains($c.Clsid)) { $acts[$c.Clsid] })
        foreach ($s in $c.Servers) {
            $a = @(Select-TcpkComActivations $il $s.Views)
            $what = "$($c.Clsid) $($s.SubKey) = $(ConvertTo-TcpkEvidenceText $s.Raw -Max 120)"
            if ($s.SubKey -eq 'LocalServer32' -and (_Identity $c $s).Kind -eq 'service') { _Census 'COM starts a service for this class, not LocalServer32' $what }
            elseif ($s.Target.Status -eq 'network') { _NetworkServer $c $s $a }
            elseif ($s.Target.Detail -eq 'managed-no-codebase') { _Census '.NET class without CodeBase, loaded by assembly name' $what }
            elseif ($s.Target.Status -ne 'resolved') { _Census "server path cannot be resolved ($($s.Target.Detail))" $what }
            elseif ($s.Target.Detail -eq 'missing-drive') { _Census 'server on a drive that is not present' $what }
            elseif ($s.Target.IsBare) { _BareServer $c $s $a }
            else { _ServerFile $c $s $a }
        }
        if (@($c.Servers | Where-Object { $_.InTree }).Count) { _Keys $c $il }

        # A DLL or program server holds its own CLSID to register itself, which is no activation.
        $files = @($c.Servers | ForEach-Object { $_.Target.Path })
        $refs = @(if ($native.ContainsKey($c.Clsid)) { $native[$c.Clsid] | Where-Object { $files -notcontains $_.Image } })
        _PerUser $c @($il + $refs)
    }
    if ($late) { _Unread "$late of $($ids.Count) classes not examined, time limit of $($script:TcpkComClassSeconds) seconds reached" }

    # --- report ----------------------------------------------------------------------------------
    foreach ($h in @(Merge-TcpkComHits -Hits $hits.ToArray())) {
        $ids3 = @($h.Clsids | Select-Object -First 10) -join ','
        if ($h.Clsids.Count -gt 10) { $ids3 = "$ids3 and $($h.Clsids.Count - 10) more" }
        $obsBasis = 'Measured'
        if ($h.Confidence -ne 'Confirmed') { $obsBasis = 'Inferred' }
        $f = @{
            Module = 'os'; RuleId = $h.Rule; Severity = $h.Severity; Confidence = $h.Confidence; Title = $h.Title
            Evidence = "clsid=$ids3; $($h.Evidence -join '; ')"; AttributionBasis = $h.Basis
            File = $h.File; Subject = $h.Subject; Dimension = $h.Dimension; ObsValue = $h.Value; Basis = $obsBasis
        }
        switch ($h.Rule) {
            'comhijack.server-writable' {
                New-TcpkFinding @f -Cwe @('CWE-732', 'CWE-427') `
                    -Description "This file is the server of a COM class that is registered for the whole machine. $($h.Description)" `
                    -Fix 'Give write access to the file and its directory to administrators and SYSTEM only. A directory under Program Files with inherited permissions is enough.'
            }
            'comhijack.server-missing-plantable' {
                New-TcpkFinding @f -Cwe @('CWE-427', 'CWE-732') `
                    -Description "A COM class is registered for the whole machine and its server file does not exist. $($h.Description) No registry write is needed: the vendor's own registration names the file." `
                    -Fix 'Remove the registration when the component is no longer shipped. Otherwise install the file in a directory only administrators can write and register that path.'
            }
            'comhijack.managed-assembly-plantable' {
                New-TcpkFinding @f -Cwe @('CWE-427', 'CWE-732') `
                    -Description "The class is a .NET class: the registration names mscoree.dll as the server and the assembly in CodeBase. That assembly does not exist. $($h.Description)" `
                    -Fix 'Remove the registration when the component is no longer shipped. Otherwise install the assembly in a directory only administrators can write, sign it with a strong name and register that CodeBase.'
            }
            'comhijack.key-writable' {
                New-TcpkFinding @f -Cwe @('CWE-732', 'CWE-427') -Description $h.Description `
                    -Fix 'Remove the write access for standard users from this key. Keys under HKLM\SOFTWARE\Classes inherit the right permissions unless an installer sets others.'
            }
            'comhijack.search-path-plantable' {
                New-TcpkFinding @f -Cwe @('CWE-427') `
                    -Description "The registration of this COM class names its server without a directory, so the program that activates the class searches for the file. $($h.Description)" `
                    -Fix 'Register the full path of the server, and install the program in a directory only administrators can write.'
            }
            'comhijack.network-path' {
                New-TcpkFinding @f -Cwe @('CWE-427') `
                    -Description 'The server of this COM class is not on this machine, so whoever controls that host, the share or an unsigned connection to it supplies the code. Nothing on it was opened: whether the file exists, its permissions and who controls the host were not measured, so this is a lead.' `
                    -Fix 'Install the server on a local disk under Program Files and register that path.'
            }
            'comhijack.per-user-plantable' {
                New-TcpkFinding @f -Cwe @('CWE-427') `
                    -Description "The class is registered in HKLM and not in HKCU, where every user can add classes and which COM reads first at medium integrity and below. $($h.Description)" `
                    -Fix 'Supply the class through a registration-free COM manifest of the program, which is used before the registry. Do not rely on a COM object loaded by a program of the user for a security decision.'
            }
            'comhijack.server-missing' {
                New-TcpkFinding @f -Fix 'Run the scan elevated, or check by hand whether a standard user can create a file at this path.'
            }
        }
    }

    if ($unread.Count) {
        $show = @($unread | Select-Object -First 10 | ForEach-Object { ConvertTo-TcpkEvidenceText $_ }) -join ' | '
        New-TcpkFinding -Module 'os' -RuleId 'comhijack.unread' -Severity 'INFO' -Confidence 'Skipped' `
            -Title "COM registrations or permissions that could not be read: $($unread.Count)" `
            -File $Path `
            -Evidence "not-read=$($unread.Count); first=$show" `
            -Description 'These keys, files, permissions or registry searches could not be read, so the result for the classes that depend on them is unknown, not clean.' `
            -Fix 'Run the scan elevated.' `
            -Subject $Path -Dimension 'com-unread' -ObsValue "$($unread.Count)" -Basis 'Measured'
    }
    if ($census.Count) {
        $total = 0
        foreach ($k in $census.Keys) { $total += $census[$k].Count }
        $parts = @(foreach ($k in $census.Keys) { "$k`: $($census[$k].Count) (first: $(ConvertTo-TcpkEvidenceText (@($census[$k] | Select-Object -First 3) -join ', ') -Max 400))" })
        New-TcpkFinding -Module 'os' -RuleId 'comhijack.server-missing-census' -Severity 'INFO' -Confidence 'Confirmed' `
            -Title "COM registrations examined and not reported: $total" `
            -File $Path `
            -Evidence ($parts -join '; ') `
            -Description 'These registrations were looked at because a file of the target names the class or its server, and were not reported for the reason given. A missing server that is not a file of the target belongs to another product on this machine: it is a lead when the machine itself is in scope, and not a defect of this vendor.' `
            -Fix 'No action for this vendor.' `
            -Subject $Path -Dimension 'com-census' -ObsValue "$total" -Basis 'Measured'
    }
}
