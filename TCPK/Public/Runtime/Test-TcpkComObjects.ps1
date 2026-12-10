function Test-TcpkComObjects {
<#
.SYNOPSIS
    E06. COM classes whose server belongs to the target.

.DESCRIPTION
    Lists the InprocServer32, InprocHandler32 and LocalServer32 registrations of the target. A
    LocalServer32 server takes calls from other processes. An in-process server or handler is loaded
    into the process that activates it. A registration is a place to look at and not a weakness:
    Test-TcpkComHijack judges the files and keys, Test-TcpkComPrivilegeEscalation who may call.

    HKLM\SOFTWARE\Classes\CLSID and the scanning user's HKCU\SOFTWARE\Classes\CLSID are searched in
    the 64-bit and the 32-bit view. A 32-bit component is registered in the 32-bit view only.

    Rules:
      com.InprocServer32, com.InprocHandler32, com.LocalServer32  INFO  one per class and server
      comobjects.unread                                           INFO  a search or key that failed

.PARAMETER NameLike
    Text to look for in the server value (case-insensitive). Used without -Path, or when -Path is a
    directory such as Program Files that holds many products.

.PARAMETER Path
    Target install directory. Only servers whose file is in it are reported. Servers are found by
    this directory, so no name is needed.

.EXAMPLE
    Test-TcpkComObjects -Path 'C:\Program Files\Acme'

.EXAMPLE
    Test-TcpkComObjects -NameLike acme

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([string[]]$NameLike, [string]$Path)

    if (-not (Assert-TcpkWindows 'Test-TcpkComObjects')) { return }

    $names = @(Get-TcpkNameTerms -NameLike $NameLike)
    $root = Get-TcpkLoadPointRoot -Path $Path
    $find = Get-TcpkComRootTerms -Root $root
    if (-not $find.Terms.Count) {
        if (-not $names.Count) { return }
        $find = [pscustomobject]@{ Terms = $names; Needles = @(); ShortRoot = '' }
    }
    $views = @('64', '32')
    if (-not (Test-TcpkDllResolveOs64)) { $views = @('32') }

    $unread = New-Object 'System.Collections.Generic.List[string]'
    $seen = @{}
    foreach ($hive in 'HKLM', 'HKCU') {
        # A user can have classes in one view and no such key in the other, and reg.exe then prints
        # nothing, as it does for a failure. A key that could not be opened is still searched.
        $here = @($views | Where-Object {
            $top = Read-TcpkRegKeyRaw -Key "$hive\SOFTWARE\Classes\CLSID" -View $_ -ValueName @('')
            $top.Exists -or -not $top.Ok
        })
        $r = Find-TcpkComClassIds -Hive $hive -Views $here -Terms $find.Terms -Needles $find.Needles
        foreach ($u in $r.Unread) { $unread.Add($u) }
        foreach ($clsid in $r.Ids) {
            $c = Get-TcpkComClass -Clsid $clsid -Hive $hive
            foreach ($u in $c.Unread) { $unread.Add($u) }
            foreach ($s in $c.Servers) {
                $file = ConvertFrom-TcpkComShortRoot -Path $s.Target.Path -ShortRoot $find.ShortRoot -Root $root
                # A value in the scanning user's own hive can use that user's variables.
                if (-not $file -and $hive -eq 'HKCU' -and $s.Raw.Contains('%')) {
                    $own = [System.Environment]::ExpandEnvironmentVariables($s.Raw)
                    if ($s.SubKey -eq 'LocalServer32') { $file = (Resolve-TcpkLoadPointCommand -Command $own).Path } else { $file = (Resolve-TcpkLoadPointDll -Value $own).Path }
                }
                if ($Path) {
                    if (-not $file -or -not (Test-TcpkPathUnderTarget -Value "`"$file`"" -InstallDir $root)) { continue }
                } elseif (-not (Test-TcpkTermMatch -Text $s.Raw -Terms $names)) { continue }
                $id = "$hive|$($s.SubKey)|$clsid|$file|$($s.Raw)".ToLowerInvariant()
                if ($seen.ContainsKey($id)) { continue }
                $seen[$id] = $true

                # NOTE: the RuleId is built dynamically and resolves to 'com.InprocServer32',
                # 'com.LocalServer32' or 'com.InprocHandler32'. A grep for those literals will
                # NOT find them here. Keep the names in this comment so rule-ID censuses and
                # the _Attack/_Category/_Finding mapping tables stay in sync with what is emitted.
                $what = 'A program that activates this COM class loads the file into its own process, with its own rights. Input reaches it from whatever that program opens or is sent.'
                $fix = 'Check how the methods handle input that the calling program took from elsewhere.'
                if ($s.SubKey -eq 'LocalServer32') {
                    $what = 'Other processes can activate this COM object by CLSID. Treat all method arguments as cross-process attacker-controllable.'
                    $fix = 'Audit each method for input validation; consider DCOM LaunchPermission constraints.'
                }
                # What was measured is that the class is registered, which is so on every healthy install.
                New-TcpkFinding -Module 'runtime' -RuleId "com.$($s.SubKey)" `
                    -Severity 'INFO' -Confidence 'Confirmed' `
                    -Title "COM $($s.SubKey) CLSID $clsid -> $($s.Raw)" `
                    -File $clsid -Evidence "$($s.Raw); hive=$hive; view=$($s.Views -join ','); path=$file" `
                    -Cwe @('CWE-668') `
                    -Description $what -Fix $fix
            }
        }
    }
    if ($unread.Count) {
        $show = @($unread | Select-Object -First 10 | ForEach-Object { ConvertTo-TcpkEvidenceText $_ }) -join ' | '
        New-TcpkFinding -Module 'runtime' -RuleId 'comobjects.unread' -Severity 'INFO' -Confidence 'Skipped' `
            -Title "COM registrations that could not be read: $($unread.Count)" `
            -File $root `
            -Evidence "not-read=$($unread.Count); first=$show" `
            -Description 'These registry searches or keys failed, so COM classes of the target may be missing from the list.' `
            -Fix 'Run the scan elevated.'
    }
}
