#requires -Version 5.1
# Facts about one setup program, for Test-TcpkInstallerPlanting. Read from the file, nothing is started.

# The framework a setup program was built with: 'wix-burn', 'nsis', 'inno-setup' or ''.
#   nsis, inno-setup  the name in the assemblyIdentity of the process manifest, which the framework
#                     writes into every stub (seen in samples of both)
#   wix-burn          the section .wixburn, which holds the description of the attached payload
#                     (documented, no sample was at hand)
# An uninstaller of the same framework carries the same mark.
function Get-TcpkInstallerMarker {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Info)
    if (@($Info.SectionNames) -contains '.wixburn') { return 'wix-burn' }
    $m = Get-TcpkPeManifestXml -Path $Path -ResourceId 1
    if (-not $m -or -not $m.Text) { return '' }
    $text = [regex]::Replace("$($m.Text)", '(?s)<!--.*?-->', '')
    $id = [regex]::Match($text, '(?is)<\s*(?:[A-Za-z0-9_.-]+:)?assemblyIdentity\b[^>]*?\bname\s*=\s*["'']\s*(Nullsoft\.NSIS\.exehead|JR\.Inno\.Setup)\s*["'']')
    if (-not $id.Success) { return '' }
    if ($id.Groups[1].Value -ieq 'JR.Inno.Setup') { return 'inno-setup' }
    return 'nsis'
}

# Is this the directory of an installed program: below Program Files or the Windows directory, and
# measured as closed to a standard user? An updater or uninstaller there is not a download, and whoever
# can put a DLL beside it is an administrator already. $false when the permissions were not read.
function Test-TcpkInstallerInProtectedDir {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Dir)
    $fx = Get-TcpkMachineFixedEnv
    if (-not $fx.Ok) { return $false }
    $roots = @(foreach ($n in 'ProgramFiles64', 'ProgramFiles86', 'SystemRoot') { "$($fx.Values[$n])" })
    if (-not (Test-TcpkPathUnderRoots -Path $Dir -Roots $roots)) { return $false }
    $w = Get-TcpkDllLoadDirWritable -Dir $Dir
    return ($w.Evaluated -and -not $w.Writable)
}

# The UAC policy "Detect application installations and prompt for elevation" of this host, for a program
# it can apply to: 32-bit and without a requestedExecutionLevel. Returns $null for any other program,
# else [pscustomobject]@{ Token; Text }.
# The policy is a setting of the scan host, and Windows applies it only to a program that its own
# heuristics take for an installer, so it does not change the severity.
function Get-TcpkInstallerDetectionNote {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Info, [AllowEmptyString()][string]$Level = '')
    if ($Level -or $Info.IsPE32Plus) { return $null }
    $r = Get-TcpkRegValueRaw -Key 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableInstallerDetection' -View '64'
    $tail = 'It applies to a 32-bit program without a declared level that Windows takes for an installer, which was not established here, and it is a setting of the machine, so severity is not raised.'
    if (-not $r.Ok) { return [pscustomobject]@{ Token = 'uac-installer-detection=not-read'; Text = "Whether Windows detects installers and asks to elevate them was not readable on this host. $tail" } }
    if (-not $r.Found) { return [pscustomobject]@{ Token = 'uac-installer-detection=not-set'; Text = "The policy that detects installers and asks to elevate them is not set on this host. $tail" } }
    if ("$($r.Value)" -eq '0') { return [pscustomobject]@{ Token = 'uac-installer-detection=0'; Text = 'The policy that detects installers and asks to elevate them is off on this host.' } }
    return [pscustomobject]@{ Token = "uac-installer-detection=$(ConvertTo-TcpkEvidenceText "$($r.Value)")(elevation-likely)"; Text = "Windows detects installers on this host and asks to elevate them; a planted DLL then runs with Administrator rights. $tail" }
}

# The names a setup program passes to LoadLibrary that a file beside it satisfies.
#   -Scan  Get-TcpkNativeLoadSites
# Returns [pscustomobject]@{ Missing; System; Calls; Unsure }: names that are nowhere, names System32 has,
# the calls behind both, and names of either kind in a call whose flags were not read.
function Get-TcpkInstallerRuntimeNames {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Info, [Parameter(Mandatory)]$Scan)
    $missing = New-Object 'System.Collections.Generic.List[string]'
    $system = New-Object 'System.Collections.Generic.List[string]'
    $calls = New-Object 'System.Collections.Generic.List[object]'
    $unsure = New-Object 'System.Collections.Generic.List[string]'
    $own = Get-TcpkRuntimeLoadOwnNames -Info $Info -FileName ([System.IO.Path]::GetFileName($Path))
    foreach ($c in @($Scan.Calls)) {
        if ($c.Kind -ne 'bare' -or @('search', 'app-dir', 'unknown') -notcontains $c.Reach) { continue }
        $stem = ConvertTo-TcpkDllStem -Name $c.Name
        if (-not $stem -or $own.Contains($stem)) { continue }
        $v = Resolve-TcpkDllPlantability -Name $c.Name -LoadKind 'delay' -ImporterPath $Path -ImporterInfo $Info
        $list = $null
        if ($v.Verdict -eq 'phantom-lead') { $list = $missing }
        elseif ($v.Verdict -eq 'app-dir-lead' -and $v.Class -eq 'system32-name') { $list = $system }
        if ($null -ne $list -and $c.Reach -eq 'unknown') { $list = $unsure }
        if ($null -eq $list -or $list.Contains($stem)) { continue }
        $list.Add($stem)
        if ($c.Reach -ne 'unknown') { $calls.Add($c) }
    }
    [pscustomobject]@{ Missing = $missing.ToArray(); System = $system.ToArray(); Calls = $calls.ToArray(); Unsure = $unsure.ToArray() }
}
