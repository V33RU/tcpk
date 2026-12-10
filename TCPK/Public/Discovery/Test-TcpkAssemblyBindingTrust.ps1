function Test-TcpkAssemblyBindingTrust {
<#
.SYNOPSIS
    A70. Assembly load redirection and CLR trust downgrades in shipped .config files.

.DESCRIPTION
    A .NET application's .config is not just settings: it steers the assembly loader and
    can switch off parts of the runtime's trust model, one XML line each. Text inside an
    XML comment is not a setting and is not reported.

    Deliberately NOT reported: a bare <bindingRedirect>. Practically every real .NET
    application ships dozens, they are how dependency versions are unified, and flagging
    them would bury the conditions below in noise. Only redirection that changes
    WHERE an assembly loads from, or that weakens trust, is reported.

    Rules:
      dotnet.codebase-remote            <codeBase href> points at http://, ftp:// or a share
                                        (UNC, WebDAV, mapped drive). A lead, because whether
                                        the program binds this assembly was not measured:
                                        HIGH    the host skips the strong-name check for the
                                                assembly (StrongName\Verification), so
                                                whoever controls the origin decides what loads
                                        MEDIUM  strong-named. The runtime checks the
                                                signature, so another file needs the key
                                        INFO    no strong name. The runtime ignores a
                                                codeBase outside the application directory
      dotnet.load-from-remote-sources   HIGH    <loadFromRemoteSources enabled="true"/>.
                                                .NET 4 sandboxes assemblies loaded from a
                                                remote origin by default; this switch grants
                                                them full trust instead.
      dotnet.legacy-security-policy     MEDIUM  <NetFx40_LegacySecurityPolicy enabled="true"/>
                                                re-enables the obsolete CAS policy model
                                                that .NET 4 replaced.
      dotnet.probing-path-escape        INFO    <probing privatePath> names a directory outside
                                                the application directory. The runtime does
                                                not search there, so the entry has no effect.
      dotnet.publisher-policy-disabled  LOW     <publisherPolicy apply="no"/> makes the
                                                application ignore publisher policy, so a
                                                vendor security update shipped that way is
                                                not picked up.
      dotnet.devpath-probing            machine.config of this host turns the DEVPATH search
                                        on: assemblies are taken from the directories in that
                                        variable first, unchecked. INFO as a state of the host.
                                        HIGH as a lead when a service of the target sets
                                        DEVPATH to a directory a standard user can write.
      dotnet.config-unread              INFO    Skipped: files that could not be read or parsed.

.PARAMETER Path
    File or directory.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return }

    $unread = New-Object 'System.Collections.Generic.List[string]'
    $skips = $null
    $onWindows = Test-TcpkIsWindows

    foreach ($f in Get-TcpkChildItemSafe -Path $Path -File) {
        if ($f.Extension -ne '.config') { continue }
        if (Test-TcpkCheckBudgetExpired) {
            Add-TcpkScanSkip -Kind 'BudgetStopped' -ItemPath "$Path (Test-TcpkAssemblyBindingTrust, stopped at $($f.FullName))"
            break
        }
        if ($f.Length -ge 4194304) { $unread.Add("$($f.FullName) (4 MB or more)"); continue }
        $text = ''
        try { $text = [IO.File]::ReadAllText($f.FullName) } catch { $unread.Add("$($f.FullName) ($($_.Exception.GetBaseException().Message))"); continue }
        if (-not $text) { continue }
        $text = [regex]::Replace($text, '(?s)<!--.*?-->', '')

        # ---- where assemblies are taken from -----------------------------------
        $cfg = $null
        if ($text -match 'codeBase|privatePath') {
            $cfg = Get-TcpkNetFxConfig -Path $f.FullName
            if (-not $cfg.Ok) { $unread.Add("$($f.FullName) ($($cfg.Error))"); $cfg = $null }
        }
        $seen = @{}
        foreach ($c in @($cfg.CodeBases | Where-Object { $_ })) {
            $at = Get-TcpkPathLocality -Path $c.Href
            $origin = $at.Class
            if ($origin -eq 'url') { $origin = $at.Detail }
            $how = switch ($origin) {
                'http'           { 'a plaintext HTTP origin' }
                'ftp'            { 'an FTP origin' }
                'unc'            { 'a UNC share' }
                'webdav'         { 'a WebDAV share' }
                'mapped-network' { 'a mapped network drive' }
                default          { '' }
            }
            if (-not $how -or $seen.ContainsKey("$($c.Name)|$($c.Href)")) { continue }
            $seen["$($c.Name)|$($c.Href)"] = $true

            # The config says whether the assembly has a strong name. Where it does not, a copy that
            # ships beside the config can.
            $token = $c.Token; $from = 'config'
            if (-not $token -and $c.Name -and $c.Name.IndexOfAny([char[]]'\/:') -lt 0 -and $c.Name.IndexOfAny($script:TcpkNoPathChars) -lt 0) {
                foreach ($ext in '.dll', '.exe') {
                    $copy = [IO.Path]::Combine($f.DirectoryName, "$($c.Name)$ext")
                    if (-not $token -and (Test-Path -LiteralPath $copy -PathType Leaf)) { $token = (Get-TcpkAssemblyIdentity -Path $copy).Token; $from = 'local-copy' }
                }
            }

            $skipText = 'none'
            if (-not $token) {
                $sev = 'INFO'; $from = 'none'; $skipText = 'not-needed'
                $why = 'The entry names an assembly without a strong name. The runtime takes such an assembly from the ' +
                    'application directory only and ignores a codeBase that points elsewhere, so this entry loads nothing.'
            } else {
                $sev = 'MEDIUM'
                $why = 'The assembly is strong-named and the runtime checks the signature of one it fetches from outside the ' +
                    'application directory, so another file is only accepted when it is signed with the same key.'
                if (-not $onWindows) { $skipText = 'not-evaluated' }
                else {
                    if ($null -eq $skips) { $skips = Get-TcpkStrongNameSkips }
                    $hit = @($skips.Entries | Where-Object { ($_.Token -eq '*' -or $_.Token -ieq $token) -and ($_.Name -eq '*' -or $_.Name -ieq $c.Name) })
                    if ($hit.Count) {
                        $sev = 'HIGH'
                        $skipText = @($hit | ForEach-Object { "$($_.Key) (view $($_.View)$(if ($_.UserList) { ', some users only' }))" } | Select-Object -Unique) -join ','
                        $why = 'The assembly is strong-named, but the registry of this host lists it for verification skipping, ' +
                            'so the runtime takes any file that claims the name and key. Whoever controls the origin, or the ' +
                            'network path to it where that is not protected, decides what runs in this process. Installers of ' +
                            'delay-signed builds leave such entries behind.'
                    } elseif (-not $skips.Ok) {
                        $skipText = "not-read ($($skips.Error))"
                        $why = "$why Whether this host skips that check could not be read."
                    }
                }
            }
            New-TcpkFinding -Module 'static' -RuleId 'dotnet.codebase-remote' `
                -Severity $sev -Confidence 'Inferred' `
                -Title "Assembly codeBase points at ${how}: $($f.Name)" `
                -File $f.FullName `
                -Evidence ("assembly=$(ConvertTo-TcpkEvidenceText $c.Name); version=$(ConvertTo-TcpkEvidenceText $c.Version); public-key-token=$(ConvertTo-TcpkEvidenceText $token); token-from=$from; " +
                    "href=$(ConvertTo-TcpkEvidenceText $c.Href); origin=$origin; strongname-skip=$skipText; skip-read-on=scan-host; loadFromRemoteSources=$("$($cfg.LoadFromRemoteSources)".ToLowerInvariant())") `
                -Cwe @('CWE-494', 'CWE-829') `
                -Subject "$($f.FullName)|$($c.Name)|$($c.Href)" -Dimension 'assembly-codebase-origin' -ObsValue $sev -Basis 'Inferred' `
                -Description ("A <codeBase> element gives $how as the place of this assembly. $why Not measured: whether the " +
                    'program binds this assembly and version, whether a local copy is found first, and whether the runtime ' +
                    'loads from a remote origin when loadFromRemoteSources is not set. The origin was not contacted.') `
                -Fix 'Ship the dependency inside the application directory and remove the codeBase element. Remove StrongName\Verification entries from hosts that are not development machines.'
        }

        # ---- loadFromRemoteSources --------------------------------------------
        $lfrs = [regex]::Match($text, '(?i)<\s*loadFromRemoteSources\b[^>]*\benabled\s*=\s*"?\s*true')
        if ($lfrs.Success) {
            New-TcpkFinding -Module 'static' -RuleId 'dotnet.load-from-remote-sources' `
                -Severity 'HIGH' -Confidence 'Confirmed' `
                -Title "loadFromRemoteSources grants full trust to remote assemblies: $($f.Name)" `
                -File $f.FullName -Evidence $lfrs.Value `
                -Cwe @('CWE-829', 'CWE-250') `
                -Description ('By default .NET 4 loads an assembly that came from a remote origin (a UNC ' +
                    'share, a downloaded file carrying the zone-identifier mark) into a restricted, ' +
                    'partially trusted sandbox. This switch removes that restriction and grants such ' +
                    'assemblies full trust. Combined with any path the application loads from that a user ' +
                    'or a network attacker can influence, it converts a file-write into code execution at ' +
                    'the application''s privilege level.') `
                -Fix 'Remove the switch and load remote content as data, not as an assembly. If a plugin genuinely must load from a share, verify its strong name or Authenticode signature against an expected publisher before loading, and keep the default sandbox.'
        }

        # ---- legacy CAS policy -------------------------------------------------
        $legacy = [regex]::Match($text, '(?i)<\s*NetFx40_LegacySecurityPolicy\b[^>]*\benabled\s*=\s*"?\s*true')
        if ($legacy.Success) {
            New-TcpkFinding -Module 'static' -RuleId 'dotnet.legacy-security-policy' `
                -Severity 'MEDIUM' -Confidence 'Confirmed' `
                -Title "Obsolete CAS security policy re-enabled: $($f.Name)" `
                -File $f.FullName -Evidence $legacy.Value `
                -Cwe @('CWE-1104', 'CWE-250') `
                -Description ('This re-enables the Code Access Security policy model that .NET 4 ' +
                    'deprecated and replaced. The legacy model is no longer maintained as a security ' +
                    'boundary, its behaviour differs from the modern transparency model the rest of the ' +
                    'framework assumes, and code that relies on it is making trust decisions with a ' +
                    'mechanism Microsoft has stated should not be used for that purpose.') `
                -Fix 'Remove the switch and port any policy the application depended on to the level-2 security transparency model. If it exists only to keep a legacy plugin working, isolate that plugin in a separate process instead of downgrading the host runtime.'
        }

        # ---- probing path outside the application directory ---------------------
        $out = @($cfg.PrivatePath | Where-Object { $_ -and (Test-TcpkPrivatePathOutside $_) })
        if ($out.Count) {
            New-TcpkFinding -Module 'static' -RuleId 'dotnet.probing-path-escape' `
                -Severity 'INFO' -Confidence 'Inferred' `
                -Title "Assembly probing path outside the application directory: $($f.Name)" `
                -File $f.FullName -Evidence "privatePath=$(ConvertTo-TcpkEvidenceText ($out -join ', '))" `
                -Cwe @('CWE-427') `
                -Description ('privatePath names a directory outside the application directory. The runtime accepts ' +
                    'only subdirectories of the application directory there and does not search the others, so the ' +
                    'entry has no effect and a file placed there is not loaded through it. Reported because the ' +
                    'application may expect an assembly from that place and load it in another way. Taken from the ' +
                    'documentation of the runtime, not tried out on this host.') `
                -Fix 'Remove the entry, or ship the assemblies in a subdirectory of the application directory and name that.'
        }

        # ---- publisher policy disabled -----------------------------------------
        $pol = [regex]::Match($text, '(?i)<\s*publisherPolicy\b[^>]*\bapply\s*=\s*"?\s*no')
        if ($pol.Success) {
            New-TcpkFinding -Module 'static' -RuleId 'dotnet.publisher-policy-disabled' `
                -Severity 'LOW' -Confidence 'Confirmed' `
                -Title "Publisher policy ignored for a dependency: $($f.Name)" `
                -File $f.FullName -Evidence $pol.Value `
                -Description ('The application opts out of publisher policy for a shared assembly. ' +
                    'Publisher policy is how a component vendor ships a servicing update that redirects ' +
                    'every consumer to a fixed version; with apply="no" this application keeps binding ' +
                    'to the version it was built against and does not pick that update up. The pinned ' +
                    'version then has to be patched by hand, and a security fix shipped through policy ' +
                    'silently does not apply here.') `
                -Fix 'Prefer an explicit bindingRedirect to a known-good version over disabling publisher policy wholesale, so the pinned version is visible and can be reviewed against advisories for that component.'
        }
    }

    # ---- DEVPATH ---------------------------------------------------------------
    # The setting is absent on a normal host, and then nothing else is looked up.
    if ($onWindows) {
        $dev = Get-TcpkDevelopmentModeConfigs
        foreach ($u in $dev.Unread) { $unread.Add($u) }
        $programs = @()
        if ($dev.Active.Count) { $programs = @(Get-TcpkNetFxPrograms -Path $Path) }
        if ($programs.Count) {
            $root = Get-TcpkLoadPointRoot $Path
            $sets = @([pscustomobject]@{ Env = (Get-TcpkMachineEnvironment); Service = ''; Program = $null }) +
                @(foreach ($x in $programs) { foreach ($n in $x.Services) { [pscustomobject]@{ Env = (Get-TcpkServiceEnvironment -ServiceName $n); Service = $n; Program = $x } } })
            foreach ($d in $sets) {
                if (-not $d.Env.Ok) { $unread.Add("$($d.Env.Key) ($($d.Env.Error))") }
                $value = "$(@($d.Env.Vars | Where-Object { $_.Name -ieq 'DEVPATH' } | Select-Object -Last 1 | ForEach-Object { $_.Value }))"
                if ($d.Service -and -not $value) { continue }
                $open = @(foreach ($e in $value.Split(';')) {
                    $at = Get-TcpkPathLocality -Path $e
                    if ($at.Class -ne 'local' -or $at.Normalized.IndexOfAny($script:TcpkNoPathChars) -ge 0) { continue }
                    $g = Get-TcpkPlantGrants -Path ([IO.Path]::Combine($at.Normalized, 'any.dll'))
                    if (-not $g.Ok) { $unread.Add("$($at.Normalized) (ACL)") }
                    if (@($g.Grants | Where-Object { $_ }).Count) { [pscustomobject]@{ Dir = $at.Normalized; By = @($g.Grants)[0] } }
                })
                $sev = 'INFO'; $conf = 'Confirmed'; $exe = ''; $tail = ''
                $scope = 'machine'
                $note = 'This is a state of the host, set by an administrator, not a defect of the target.'
                if ($d.Service) {
                    $exe = $d.Program.Exe; $scope = "service:$($d.Service)"
                    $tail = "; loader=$($d.Program.Loader.Token); loader-class=$($d.Program.Loader.Class)"
                    $note = "The service $($d.Service), which runs $exe, sets DEVPATH in its own environment."
                    if ($open.Count) {
                        $sev = 'HIGH'; $conf = 'Inferred'
                        $note = "$note A standard user can create files in $($open[0].Dir), so an assembly placed there under the name of one the service uses is loaded into it. Not measured: which of the runtimes of this host the service starts."
                    }
                }
                $subject = $dev.Active[0]
                if ($d.Service) { $subject = $d.Env.Key }
                $sa = Resolve-TcpkHostStateBasis -ImagePath $exe -TargetRoot $root -ActionableSeverity $sev -Subject $subject
                New-TcpkFinding -Module 'static' -RuleId 'dotnet.devpath-probing' -Severity $sa.Severity -Confidence $conf `
                    -Title "DEVPATH assembly search is turned on ($scope)" -File $dev.Active[0] `
                    -Evidence ("scope=$scope; devpath=$(ConvertTo-TcpkEvidenceText $value.Replace(';', ', ')); writable=$(@($open | ForEach-Object { "$($_.Dir) ($($_.By))" }) -join ', '); " +
                        "machine-config=$($dev.Active -join ', '); read-on=scan-host$tail") `
                    -Cwe @('CWE-427') -AttributionBasis $sa.Basis -Subject $sa.Subject -Dimension 'assembly-devpath' -ObsValue $sev -Basis 'Inferred' `
                    -Description ('machine.config sets developmentMode developerInstallation="true". The .NET Framework runtime ' +
                        'then takes assemblies from the directories in the DEVPATH variable first, without a check of ' +
                        "version or signature. The setting is meant for development machines. $note") `
                    -Fix 'Remove the developmentMode element from machine.config and the DEVPATH variable on every host that is not a development machine.'
            }
        }
    }

    if ($unread.Count) {
        $u = @($unread | Select-Object -Unique)
        New-TcpkFinding -Module 'static' -RuleId 'dotnet.config-unread' -Severity 'INFO' -Confidence 'Skipped' `
            -Title "Assembly loader settings that could not be read: $($u.Count)" `
            -File $u[0] -Evidence "count=$($u.Count); $(@($u | Select-Object -First 5) -join '; ')" `
            -Subject $Path -Dimension 'dotnet-config-unread' -ObsValue "$($u.Count)" -Basis 'Measured' `
            -Description 'These files name assembly locations or were too large or locked, and could not be read or parsed. They were not judged. This is not a clean result.' `
            -Fix 'Run the scan elevated, and open the named files by hand.'
    }
}
