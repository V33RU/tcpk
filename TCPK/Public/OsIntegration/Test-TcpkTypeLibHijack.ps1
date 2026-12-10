function Test-TcpkTypeLibHijack {
<#
.SYNOPSIS
    Type libraries the target registers: a path value or file a standard user can change, a
    value that is not a path, and per-user overrides.

.DESCRIPTION
    COM marshals many interfaces with the help of a type library. LoadRegTypeLib looks the file up
    under HKLM\SOFTWARE\Classes\TypeLib\{LIBID}\<version>\<lcid>\win32 or win64 and passes the
    value to LoadTypeLib. LoadTypeLib treats text that is not a type library, DLL or EXE as a
    moniker and binds it (documented), so a value such as 'script:...' runs a script in the
    process that asked for the library.

    What a standard user controls therefore decides the result:

      the registry value   code runs in every process that loads the library
      the file only        the library can describe other interfaces and structures than the real
                           one. LoadTypeLib reads a DLL or EXE as data, so this is not DLL code
                           execution, and what it leads to was not established.

    A library belongs to the target when a registered path is below -Path, or when a class whose
    server file is below -Path names it (CLSID\{x}\TypeLib). Rights are decided by SID and access
    mask.

    Rules:
      comhijack.typelib-key-writable    MEDIUM  Confirmed  a standard user can change the value
      comhijack.typelib-file-plantable  MEDIUM  Inferred   the file is below -Path and a standard
                                                           user can replace or create it
      comhijack.typelib-moniker         MEDIUM  Inferred   the HKLM value is a moniker. Writing it
                                                           took administrator rights, so it is the
                                                           vendor's choice or a trace of tampering
      comhijack.typelib-per-user        LOW     Inferred   the scanning user has another value in
                                                           HKCU, which reaches his processes only
      comhijack.typelib-census          INFO               examined and not reported, by reason
      comhijack.typelib-unread          INFO    Skipped    keys and ACLs that were not read

    Evidence names the account of an out-of-process server that uses the library (loader=). It
    does not raise the severity: that the server loads the library was not observed.

    NOT REPORTED
      * A library that could be overridden in HKCU. That is true of every one of them.
      * A library inside a DLL or EXE that a standard user can replace. The file is the problem,
        and the checks on files and COM servers report it.
      * Interfaces (Interface\{IID}\TypeLib) are not searched for further libraries.

.PARAMETER Path
    Install directory of the target, or a file in it.

.EXAMPLE
    Test-TcpkTypeLibHijack -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkTypeLibHijack')) { return }

    $target = Get-TcpkComTargetClasses -Root (Get-TcpkLoadPointRoot -Path $Path)
    $unread = New-Object 'System.Collections.Generic.List[string]'
    foreach ($u in @($target.Unread)) { $unread.Add($u) }
    $census = [ordered]@{}
    $sample = New-Object 'System.Collections.Generic.List[string]'
    function _Census([string]$reason, [string]$detail) {
        if (-not $census.Contains($reason)) { $census[$reason] = 0 }
        $census[$reason] = [int]$census[$reason] + 1
        if ($sample.Count -lt 8) { $sample.Add("$reason -> $detail") }
    }

    # LIBID -> the classes of the target that name it.
    $libs = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($c in @($target.Classes)) {
        if ($c.LibId -notmatch $script:TcpkComGuidRx) { continue }
        if (-not $libs.ContainsKey($c.LibId)) { $libs[$c.LibId] = New-Object 'System.Collections.Generic.List[object]' }
        $libs[$c.LibId].Add($c)
    }
    $base = "$script:TcpkComClassesKey\TypeLib"
    foreach ($v in @(if ($target.SearchTerms.Count) { Get-TcpkComViews })) {
        foreach ($t in @($target.SearchTerms)) {
            $s = Search-TcpkRegData -Key $base -Text $t -View $v
            if (-not $s.Ok) { $unread.Add("search of $(Format-TcpkRegKeyView $base $v) ($($s.Error))"); continue }
            foreach ($k in @($s.Keys)) {
                if (-not "$k".StartsWith("$base\", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
                $id = "$k".Substring($base.Length + 1).Split([char]'\')[0]
                if ($id -match $script:TcpkComGuidRx -and -not $libs.ContainsKey($id)) { $libs[$id] = New-Object 'System.Collections.Generic.List[object]' }
            }
        }
    }

    # The account of the strongest out-of-process server that names the library.
    function _Loader($classes) {
        $best = [pscustomobject]@{ Class = 'none-found'; Token = 'none-found' }
        foreach ($c in @($classes)) {
            $id = Get-TcpkComAppIdentity -AppId $c.AppId -View $c.View
            foreach ($u in @($id.Unread)) { $unread.Add($u) }
            if ($id.Class -eq 'none-found' -or ($best.Class -ne 'none-found' -and $id.Class -ne 'system')) { continue }
            $best = [pscustomobject]@{ Class = $id.Class; Token = (New-TcpkLoaderContext -Kind 'com' -Name $c.Clsid -Account $id.Account -Class $id.Class).Tag }
            if ($id.Class -eq 'system') { break }
        }
        return $best
    }

    foreach ($lib in @($libs.Keys)) {
        if (Test-TcpkCheckBudgetExpired) { $unread.Add('the remaining type libraries (time budget of the check used up)'); break }
        $reg = Get-TcpkTypeLibEntries -LibId $lib -Classes $script:TcpkComClassesKey -RootNames $target.RootNames
        $entries = @($reg.Entries)
        $users = $libs[$lib].ToArray()
        # The search matches any text; a library that is not below -Path and that no class of the
        # target names is somebody else's.
        if (-not $users.Count -and -not @($entries | Where-Object { $_.Value.InTree }).Count) { continue }
        foreach ($u in @($reg.Unread)) { $unread.Add($u) }
        $ldr = $null
        $tie = 'path'
        if ($users.Count) { $tie = "class:$($users[0].Clsid)" }

        foreach ($e in $entries) {
            $val = $e.Value
            $fact = "libid=$lib; slot=$($e.Slot); view=$($e.View); value=$(ConvertTo-TcpkEvidenceText $e.Raw); value-kind=$($e.Kind); attribution=$tie"

            $k = Get-TcpkKeyWriteGrants -Key $e.Key -View $e.View -Need 'SetValue'
            if (-not $k.Ok) { $unread.Add("ACL of $(Format-TcpkRegKeyView $e.Key $e.View) ($($k.Error))") }
            elseif (@($k.Grants).Count) {
                if (-not $ldr) { $ldr = _Loader $users }
                $who = 'No class with an account of its own was found for it, so the code runs as whoever uses the library, other users of this machine included.'
                if ($ldr.Class -ne 'none-found') { $who = "A server of the target that names the library runs under another account ($($ldr.Token)). Whether that server loads the library was not observed." }
                New-TcpkFinding -Module 'os' -RuleId 'comhijack.typelib-key-writable' -Severity 'MEDIUM' -Confidence 'Confirmed' `
                    -Title "A standard user can change the registered path of type library $lib ($($e.Slot))" `
                    -File $e.Key `
                    -Evidence "$fact; grants=$(ConvertTo-TcpkEvidenceText (@($k.Grants | Select-Object -First 4) -join ' , ')); loader=$($ldr.Token); loader-class=$($ldr.Class)" `
                    -Cwe @('CWE-732', 'CWE-427') -AttributionBasis 'established-footprint' -Subject $e.Key `
                    -Description "LoadRegTypeLib takes the library from this value in HKLM, for every user. A value that is not a file is parsed as a moniker and bound, so a standard user who writes a script moniker here gets it run in the next process that loads the library. $who The value and the key permissions were read on this host; no library was loaded." `
                    -Fix 'Remove the write grant, so that the key inherits the permissions of HKLM\SOFTWARE\Classes. Check the value against the one the installer writes.'
            }

            if ($val.Form -eq 'moniker') {
                if (-not $ldr) { $ldr = _Loader $users }
                New-TcpkFinding -Module 'os' -RuleId 'comhijack.typelib-moniker' -Severity 'MEDIUM' -Confidence 'Inferred' `
                    -Title "Type library $lib of the target is registered as a moniker, not a file ($($e.Slot)): $(ConvertTo-TcpkEvidenceText $e.Raw 120)" `
                    -File $e.Key -Evidence "$fact; loader=$($ldr.Token); loader-class=$($ldr.Class)" `
                    -Cwe @('CWE-829', 'CWE-427') -AttributionBasis 'established-footprint' -Subject "$($e.Key)\(value)" `
                    -Description 'LoadTypeLib binds a value that is not a file as a moniker in the process that asked for the library. A library registration normally names a .tlb, DLL or EXE. The key is in HKLM, so an administrator or an installer wrote this. It is either how the vendor built it or a sign that the registration was changed to run something else. What the moniker names was not opened.' `
                    -Fix 'Compare the value with the one the installer writes. If it differs, treat the host as tampered with. If the vendor ships it, register the library file instead.'
                continue
            }
            if ($val.Form -eq 'network') { _Census 'file on a network path, not opened' "$lib $($e.Slot) -> $(ConvertTo-TcpkEvidenceText $e.Raw 160)"; continue }
            if ($val.Form -ne 'file') { _Census 'value names no file that can be resolved' "$lib $($e.Slot) -> $(ConvertTo-TcpkEvidenceText $e.Raw 160)"; continue }

            $g = Get-TcpkLoadTargetGrants -Target $val.Target
            if (-not $g.How) {
                if (-not $g.AclOk -and $g.State -ne 'not-a-file') { $unread.Add("ACL of $($val.Target.Path)") }
                continue
            }
            if (-not $val.InTree) { _Census 'file a standard user controls, outside the audited tree' "$lib $($e.Slot) -> $($val.Target.Path)"; continue }
            $isLib = ((Get-TcpkWinPathLeaf $val.Target.Path) -match '(?i)\.(tlb|olb)$')
            if ($g.State -eq 'present' -and -not $isLib) { _Census 'library inside a program file a standard user can replace, reported for that file' "$lib $($e.Slot) -> $($val.Target.Path)"; continue }

            if (-not $ldr) { $ldr = _Loader $users }
            $plant = ''
            if ($g.Item -eq 'dir') { $plant = "plant-dir=$(ConvertTo-TcpkEvidenceText $g.Object); " }
            $verb = 'replace the'
            if ($g.How -eq 'create') { $verb = 'create the missing' }
            New-TcpkFinding -Module 'os' -RuleId 'comhijack.typelib-file-plantable' -Severity 'MEDIUM' -Confidence 'Inferred' `
                -Title "A standard user can $verb type library file of ${lib} ($($e.Slot)): $(Get-TcpkWinPathLeaf $val.Target.Path)" `
                -File "$($val.Target.Path)" `
                -Evidence "$fact; resolved=$(ConvertTo-TcpkEvidenceText $val.Target.Path); target-state=$($g.State); how=$($g.How); item=$($g.Item); ${plant}grants=$(ConvertTo-TcpkEvidenceText (@($g.Grants | Select-Object -First 4) -join ' , ')); loader=$($ldr.Token); loader-class=$($ldr.Class)" `
                -Cwe @('CWE-732', 'CWE-427') -AttributionBasis 'established-footprint' -Subject "$($val.Target.Path)" `
                -Description "The target registers this file as a type library for every user. $(Format-TcpkLoadTargetHow $g) Processes that marshal the interfaces of the library then work with the layout the substitute describes. LoadTypeLib reads the file as data, so this alone does not run code of a planted DLL; what a wrong layout leads to in those processes was not established." `
                -Fix 'Install the type library in a directory only administrators can write and register that path. Delete the registration if the library is no longer shipped.'
        }

        # HKCU\Software\Classes is merged over HKLM for processes of that user (documented).
        # Whether an elevated process honours it is not established.
        $own = Get-TcpkTypeLibEntries -LibId $lib -Classes 'HKCU\Software\Classes' -RootNames $target.RootNames
        foreach ($u in @($own.Unread)) { $unread.Add($u) }
        foreach ($e in @($own.Entries)) {
            if ($e.Value.InTree -or @($entries | Where-Object { $_.Slot -ieq $e.Slot -and $_.Raw -ieq $e.Raw }).Count) { continue }
            New-TcpkFinding -Module 'os' -RuleId 'comhijack.typelib-per-user' -Severity 'LOW' -Confidence 'Inferred' `
                -Title "The scanning user overrides type library $lib of the target ($($e.Slot)): $(ConvertTo-TcpkEvidenceText $e.Raw 120)" `
                -File $e.Key `
                -Evidence "libid=$lib; slot=$($e.Slot); view=$($e.View); value=$(ConvertTo-TcpkEvidenceText $e.Raw); form=$($e.Value.Form); attribution=$tie; hive-user=$(Get-TcpkCurrentUserSid); loader-class=none-found" `
                -Cwe @('CWE-427') -AttributionBasis 'established-footprint' -Subject $e.Key `
                -Description 'HKCU of the user who ran this scan registers the library with another value than HKLM, and the value is not a file of the target. Processes of that user take the HKCU value. The user can write the key anyway, so no boundary is crossed. An entry the user did not set is a sign of persistence, above all when the value is a moniker. Hives of other users were not read.' `
                -Fix 'Delete the HKCU registration unless a per-user installation of the product made it.'
        }
    }

    if ($census.Count) {
        $total = 0
        foreach ($k in $census.Keys) { $total += [int]$census[$k] }
        New-TcpkFinding -Module 'os' -RuleId 'comhijack.typelib-census' -Severity 'INFO' -Confidence 'Confirmed' `
            -Title "Type library registrations examined and not reported: $total" -File $Path `
            -Evidence "$(@($census.Keys | ForEach-Object { "$_ : $($census[$_])" }) -join '; ') | sample: $($sample -join ' | ')" `
            -Description 'Type library registrations of the target that were looked at and left out of the findings, counted by reason.' `
            -Fix 'No action. Use the list to follow an entry by hand.'
    }
    if ($unread.Count) {
        $list = @($unread | Select-Object -Unique)
        New-TcpkFinding -Module 'os' -RuleId 'comhijack.typelib-unread' -Severity 'INFO' -Confidence 'Skipped' `
            -Title "Type library check: $($list.Count) item(s) could not be read" -File $Path `
            -Evidence (ConvertTo-TcpkEvidenceText (@($list | Select-Object -First 12) -join ' , ') 1500) `
            -Description 'These registry keys or permissions were not read, so the type libraries behind them are unknown. They are not clean results.' `
            -Fix 'Run the check again from an elevated session, or look at the listed items by hand.'
    }
}
