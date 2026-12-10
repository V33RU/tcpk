#requires -Version 5.1
# Where a PyInstaller onefile program unpacks its DLLs, and what a standard user can do there. Used by
# Test-TcpkPyInstallerExtract. No findings are created here.
#
#   Get-TcpkPyiExtractBases  the base directories one program unpacks under, per account that starts it
# What a standard user can do to a base is asked through Get-TcpkPythonDirPlantRisk (_PythonPath.ps1).
#
# LOADER FACTS
#   * At every start a onefile bootloader creates a new directory _MEI<digits> under the base, writes
#     the binaries of its archive there and loads them from there (PyInstaller documentation).
#   * The base is the run-time option pyi-runtime-tmpdir when the build sets it, else the temp
#     directory of the process (PyInstaller documentation). The bootloaders read for this check
#     import GetTempPathW, which takes TMP, then TEMP (documented). A newer bootloader expands
#     environment variables in the option and makes a relative value absolute against the working
#     directory: its messages say so (seen in its strings, not run).
#   * LocalSystem: the TMP and TEMP of a service come from its Environment value, then the machine
#     environment; the same assumption as the .NET single-file check (_DotnetHost.ps1). GetTempPath2W
#     gives LocalSystem %SystemRoot%\SystemTemp, which only SYSTEM and administrators can write
#     (documented). Another service account, and a user, get the temp directory of their own
#     profile (documentation knowledge), which is not read and is not a place another user writes.

$script:TcpkPyiExtractScanCap = 400
$script:TcpkPyiExtractProgCap = 32

# The base directories one program unpacks under, one record per directory with the starts that use
# it. Returns @({ Dir; Source; Text; Contexts }) where Source is
#   option       the build sets pyi-runtime-tmpdir
#   service      TMP or TEMP in the Environment value of the service
#   machine      TMP or TEMP of the machine environment (host state)
#   system-temp  %SystemRoot%\SystemTemp (a bootloader that imports GetTempPath2W, for LocalSystem)
# A start that does not lead to a judged local directory is added to -Open with the reason.
#   -Loader   Get-TcpkImporterLoaderContext of the program
#   -Option   Get-TcpkPyInstallerOptionValue for pyi-runtime-tmpdir
#   -Boot     Get-TcpkPyiBootloaderInfo
function Get-TcpkPyiExtractBases {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Program, [Parameter(Mandatory)]$Loader, [Parameter(Mandatory)]$Option,
        [Parameter(Mandatory)]$Boot, [Parameter(Mandatory)][AllowEmptyCollection()]$Open, [string]$Bitness = '64'
    )
    $out = [ordered]@{}
    $add = {
        param([string]$Dir, [string]$Source, [string]$Text, $Context)
        $d = "$Dir".Trim().Trim('"').TrimEnd('\', '/')
        if (-not $d) { return }
        $k = "$(ConvertTo-TcpkLoaderKey $d)|$Source"
        if (-not $out.Contains($k)) {
            $out[$k] = [pscustomobject]@{ Dir = $d; Source = $Source; Text = $Text; Contexts = (New-Object 'System.Collections.Generic.List[object]') }
        }
        if ($Context) { $out[$k].Contexts.Add($Context) }
    }
    # A value as the loader sees it, '' with a line in -Open when it is not a local absolute path.
    $local = {
        param([string]$Value, [string]$What)
        $v = "$Value".Trim().Trim('"')
        $loc = Get-TcpkPathLocality -Path $v
        if ($loc.IsNetwork) { $Open.Add("$What is $v, on a share ($($loc.Class)): not opened"); return '' }
        if ("$($loc.Class)" -eq 'relative') { $Open.Add("$What is '$v', relative: it is taken against the working directory of the process, which is not known"); return '' }
        if ("$($loc.Class)" -ne 'local') { $Open.Add("$What is '$v' ($($loc.Class)): not judged"); return '' }
        return $v
    }
    $ctxs = @(@($Loader.Contexts) | Where-Object { $_ })

    if ($Option.Found) {
        $raw = "$($Option.Value)".Trim()
        if (-not $raw) { $Open.Add("pyi-runtime-tmpdir of $Program has no value: where it unpacks was not judged"); return }
        # One reading per start: the variables of a service and of a user differ. Nobody found: the
        # user who starts it.
        $who = @($ctxs)
        if (-not $who.Count) { $who = @($null) }
        foreach ($c in $who) {
            $val = $raw
            if ($raw.Contains('%')) {
                $ident = ConvertTo-TcpkPythonEnvIdentity -Context $c
                $le = $null
                if ($c) {
                    if ("$($c.Kind)" -eq 'service' -and "$($c.Name)") {
                        $le = Get-TcpkLoaderEnvironment -ServiceName "$($c.Name)"
                        if (-not $le.Ok) { $Open.Add("environment of service $($c.Name)"); continue }
                    }
                }
                $x = Expand-TcpkLoaderEnvString -Value $raw -Identity $ident -Bitness $Bitness -LoaderEnv $le
                if (-not $x.Complete) { $Open.Add("pyi-runtime-tmpdir '$raw' of ${Program}: $(@($x.Unresolved) -join ',') not known for $ident"); continue }
                $val = "$($x.Value)"
            }
            $val = & $local $val "pyi-runtime-tmpdir of $Program"
            if ($val) { & $add $val 'option' "pyi-runtime-tmpdir=$raw" $c }
        }
        return @($out.Values)
    }

    foreach ($c in $ctxs) {
        $cls = "$($c.Class)"
        # A user's own temp directory, elevated or not, is not written by another user.
        if (@('system', 'service-account') -notcontains $cls) { continue }
        $svc = ''
        if ("$($c.Kind)" -eq 'service') { $svc = "$($c.Name)" }
        $le = Get-TcpkLoaderEnvironment -ServiceName $svc -IncludeMachine
        if (-not $le.Ok) { $Open.Add("environment of $($c.Tag), so its temp directory"); continue }
        $hit = $null
        foreach ($nm in 'TMP', 'TEMP') {
            $v = Get-TcpkLoaderEnvValue -LoaderEnv $le -Name $nm
            if ($v -and "$($v.Value)".Trim()) { $hit = $v; break }
        }
        $src = 'machine'
        if ($hit -and -not $hit.Ambient) { $src = 'service' }
        if ($cls -ne 'system' -and $src -ne 'service') {
            Write-Verbose "PyInstaller extract: $($c.Tag) unpacks below the temp directory of its own profile, which is not read"
            continue
        }
        if ($src -ne 'service' -and "$($Boot.TempApi)" -eq 'GetTempPath2W') {
            & $add "$(Get-TcpkLoadPointSystemRoot)\SystemTemp" 'system-temp' 'GetTempPath2W for LocalSystem' $c
            continue
        }
        if (-not $hit) { $Open.Add("TMP and TEMP of $($c.Tag) were not found, so its temp directory"); continue }
        $x = Expand-TcpkLoaderEnvString -Value "$($hit.Value)" -Identity (ConvertTo-TcpkPythonEnvIdentity -Context $c) -Bitness $Bitness -LoaderEnv $le
        if (-not $x.Complete) { $Open.Add("$($hit.Name)=$($hit.Value) of $($c.Tag): $(@($x.Unresolved) -join ',') not known"); continue }
        $val = & $local "$($x.Value)" "$($hit.Name) of $($c.Tag)"
        if ($val) { & $add $val $src "$($hit.Name)=$($hit.Value)" $c }
    }
    return @($out.Values)
}
