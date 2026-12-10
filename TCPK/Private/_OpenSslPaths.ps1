#requires -Version 5.1
# The directories an OpenSSL library has compiled in, and what a standard user can put there. Used
# by Test-TcpkOpenSslPaths. No findings are created here.
#
#   Get-TcpkOpenSslBuild        version and compiled directories of one library or program
#   Get-TcpkOpenSslDriveRoots   the drives a path without a drive letter can land on
#   Resolve-TcpkOpenSslDir      one compiled directory as local paths, or why not
#   Get-TcpkOpenSslConfLoad     does this build read the configuration file without being asked
#   Test-TcpkOpenSslSureContext does one loader context land on a given drive for sure
#   Get-TcpkOpenSslGrade        severity, confidence and evidence of one plantable location
#
# LOADER FACTS (OpenSSL documentation and source, from memory; nothing is run):
#   - libcrypto carries OPENSSLDIR, ENGINESDIR and, from 3.0, MODULESDIR as compiled texts.
#     OpenSSL_version() returns them as 'OPENSSLDIR: "<dir>"', 'ENGINESDIR: "<dir>"' and
#     'MODULESDIR: "<dir>"' (1.0.2 has the first one only), and the version text
#     'OpenSSL x.y.z <date>' is in the library as well. A program that links OpenSSL statically
#     carries the same texts.
#   - The default configuration file is the file the OPENSSL_CONF environment variable names, else
#     <OPENSSLDIR>/openssl.cnf.
#   - When it is read: 3.x reads it when the library initialises (OPENSSL_INIT_LOAD_CONFIG is a
#     default). 1.1.1 reads it when libssl initialises (a default of OPENSSL_init_ssl), not for
#     libcrypto alone. 1.1.0 and 1.0.x read it only when the application asks. An application can
#     turn the default off: not measured.
#   - A configuration file can make the process load a DLL: an engine through dynamic_path, a 3.x
#     provider through module (config(5)). So whoever can create or replace openssl.cnf there
#     decides what DLL every process that uses the library loads.
#   - ENGINESDIR and MODULESDIR are searched when the application or the configuration loads an
#     engine or a provider by name. Whether this one does is not read: a lead.
#   - On Windows a path without a drive ('/usr/local/ssl', a build default of MinGW and of 1.0.2) is
#     taken on the current drive of the process. A service is started in %SystemRoot%\System32
#     (documentation knowledge), so it lands on the system drive. For any other process the current
#     drive is not known: the drive of the program is assumed, and that is not established.
# The OpenSSL advisory of 2019 and several vendor advisories describe this class. A finding names
# the compiled text so the CVE lookup can be asked for the version before it is called new.

$script:TcpkOpenSslNames = @('libcrypto*.dll', 'libeay32*.dll')
$script:TcpkOpenSslScanCap = 300   # other programs and libraries read for a static OpenSSL
$script:TcpkOpenSslStaticMin = 512KB # smallest program read for a static OpenSSL
$script:TcpkOpenSslLibCap = 64      # files that carry OpenSSL, whose loader context is read
$script:TcpkOpenSslRx = @{
    OpensslDir = 'OPENSSLDIR: "([^"\x00-\x1f]{1,260})"'
    EnginesDir = 'ENGINESDIR: "([^"\x00-\x1f]{1,260})"'
    ModulesDir = 'MODULESDIR: "([^"\x00-\x1f]{1,260})"'
    Version    = 'OpenSSL (\d+)\.(\d+)\.(\d+)([a-z]{0,2})(?:-[A-Za-z0-9.]+)? +\d{1,2} [A-Z][a-z]{2} \d{4}'
}

# Version and compiled directories of one file, from its narrow text (the texts are ASCII).
# Returns [pscustomobject]@{ Found; Version; Major; Minor; Patch; OpensslDir; EnginesDir; ModulesDir;
# Ssl; Note }. Found: an OPENSSLDIR text is there. Version '' when none was found or two disagree.
# Ssl: the file carries libssl too (a static link: the libssl function names of the 1.1.1 error
# tables), so 1.1.1 reads the configuration without another library.
function Get-TcpkOpenSslBuild {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $st = @{ Stop = $false; Rx = $script:TcpkOpenSslRx; Hits = @{ OpensslDir = @(); EnginesDir = @(); ModulesDir = @(); Version = @() }; Ssl = $false }
    Invoke-TcpkOnFileText -Path $Path -State $st -Utf8Only -OnText {
        param($Text, $Src, $S)
        if (-not $Text -or $Text.IndexOf('OPENSSLDIR: ', [System.StringComparison]::Ordinal) -lt 0) { return }
        foreach ($k in @('OpensslDir', 'EnginesDir', 'ModulesDir')) {
            foreach ($m in [regex]::Matches($Text, $S.Rx[$k])) { $S.Hits[$k] += $m.Groups[1].Value }
        }
        foreach ($m in [regex]::Matches($Text, $S.Rx.Version)) { $S.Hits.Version += "$($m.Groups[1].Value).$($m.Groups[2].Value).$($m.Groups[3].Value)$($m.Groups[4].Value)" }
        if ($Text.IndexOf('SSL_CTX_new', [System.StringComparison]::Ordinal) -ge 0) { $S.Ssl = $true }
    }
    $res = [pscustomobject]@{ Found = $false; Version = ''; Major = -1; Minor = -1; Patch = -1; OpensslDir = ''; EnginesDir = ''; ModulesDir = ''; Ssl = [bool]$st.Ssl; Note = '' }
    $dirs = @($st.Hits.OpensslDir | Select-Object -Unique)
    if (-not $dirs.Count) { return $res }
    $res.Found = $true
    $res.OpensslDir = "$($dirs[0])"
    if ($dirs.Count -gt 1) { $res.Note = "$($dirs.Count) OPENSSLDIR texts; the first one is used" }
    $e = @($st.Hits.EnginesDir | Select-Object -Unique); if ($e.Count) { $res.EnginesDir = "$($e[0])" }
    $m = @($st.Hits.ModulesDir | Select-Object -Unique); if ($m.Count) { $res.ModulesDir = "$($m[0])" }
    $v = @($st.Hits.Version | Select-Object -Unique)
    if ($v.Count -eq 1) {
        $res.Version = "$($v[0])"
        $p = [regex]::Match($res.Version, '^(\d+)\.(\d+)\.(\d+)')
        $res.Major = [int]$p.Groups[1].Value; $res.Minor = [int]$p.Groups[2].Value; $res.Patch = [int]$p.Groups[3].Value
    } elseif ($v.Count -gt 1) { $res.Note = (@($res.Note, "version texts disagree: $($v -join ', ')") | Where-Object { $_ }) -join '; ' }
    return $res
}

# The drives a compiled path without a drive letter can land on: the system drive (services) and
# the drive of the program (assumed for everything else). '' when not known.
function Get-TcpkOpenSslDriveRoots {
    [CmdletBinding()]
    param([AllowEmptyString()][string]$Program = '')
    $sys = ''
    $fx = Get-TcpkMachineFixedEnv
    if ($fx -and $fx.Values) { $sys = "$($fx.Values['SystemDrive'])" }
    if (-not $sys) { $sys = "$env:SystemDrive" }
    $prog = ''
    if ($Program -match '^[A-Za-z]:[\\/]') { $prog = $Program.Substring(0, 2) }
    [pscustomobject]@{ System = $sys.TrimEnd('\', '/'); Program = $prog }
}

# One compiled directory text as local paths. Writes [pscustomobject]@{ State; Path; Drive; Detail }:
#   State  local (measured next), network (on a share or a mapped drive: never opened), other
#          (relative, a missing drive, or not a path: not judged)
#   Drive  compiled      the text names a drive itself
#          system-drive  a path without a drive, on the system drive (Also: the program's drive is
#                        the same one)
#          program-drive a path without a drive, on the drive of the program (assumed)
function Resolve-TcpkOpenSslDir {
    [CmdletBinding()]
    param([AllowEmptyString()][string]$Value, [Parameter(Mandatory)]$Drives)
    $v = "$Value".Trim()
    if (-not $v -or $v -ieq 'N/A') { return }
    $sep = [string][System.IO.Path]::DirectorySeparatorChar
    $loc = Get-TcpkPathLocality -Path $v
    if ($loc.IsNetwork) { return [pscustomobject]@{ State = 'network'; Path = $v; Drive = 'compiled'; Detail = "$($loc.Class)"; Also = $false } }
    if ("$($loc.Class)" -eq 'local') {
        $p = $v.Replace('/', '\').Replace('\', $sep).TrimEnd('\', '/')
        if ($p.Length -eq 2) { $p += $sep }
        return [pscustomobject]@{ State = 'local'; Path = $p; Drive = 'compiled'; Detail = ''; Also = $false }
    }
    $rooted = (($v.StartsWith('/') -or $v.StartsWith('\')) -and -not ($v.StartsWith('//') -or $v.StartsWith('\\')))
    if ("$($loc.Class)" -ne 'relative' -or -not $rooted) {
        return [pscustomobject]@{ State = 'other'; Path = $v; Drive = 'compiled'; Detail = "$($loc.Class)"; Also = $false }
    }
    $rest = $v.Replace('/', '\').Replace('\', $sep).TrimEnd('\', '/')
    $seen = @{}
    foreach ($d in @(@($Drives.System, 'system-drive'), @($Drives.Program, 'program-drive'))) {
        if (-not $d[0]) { continue }
        $p = "$($d[0])".TrimEnd('\', '/') + $rest
        $k = $p.ToLowerInvariant()
        if ($seen.ContainsKey($k)) { $seen[$k].Also = $true; continue }
        if ("$($d[0])" -match '^[A-Za-z]:$') {
            $dl = Get-TcpkPathLocality -Path ("$($d[0])" + '\')
            if ("$($dl.Class)" -ne 'local') {
                [pscustomobject]@{ State = $(if ($dl.IsNetwork) { 'network' } else { 'other' }); Path = $p; Drive = $d[1]; Detail = "$($dl.Class)"; Also = $false }
                continue
            }
        }
        $o = [pscustomobject]@{ State = 'local'; Path = $p; Drive = $d[1]; Detail = ''; Also = $false }
        $seen[$k] = $o
        $o
    }
}

# Does this build read the default configuration file without the application asking?
# Returns [pscustomobject]@{ When; Sure }:
#   init         3.x: when libcrypto initialises
#   libssl-init  1.1.1 with libssl in the same program or folder
#   on-request   1.1.1 without libssl, 1.1.0 and 1.0.x: only when the application asks
#   unknown      no version text was read
function Get-TcpkOpenSslConfLoad {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Build, [bool]$Libssl)
    if ($Build.Major -lt 0) { return [pscustomobject]@{ When = 'unknown'; Sure = $false } }
    if ($Build.Major -ge 3) { return [pscustomobject]@{ When = 'init'; Sure = $true } }
    if ($Build.Major -eq 1 -and $Build.Minor -eq 1 -and $Build.Patch -ge 1 -and $Libssl) { return [pscustomobject]@{ When = 'libssl-init'; Sure = $true } }
    return [pscustomobject]@{ When = 'on-request'; Sure = $false }
}

# Does a loader context take a path of this drive kind for sure? A compiled drive holds for every
# context. The system drive holds for a service started by the service control manager (its current
# directory is System32), not for one a wrapper starts in a directory of its own. The program's
# drive is an assumption for any context. A context that rests on something not read (Unsure) is
# never sure.
function Test-TcpkOpenSslSureContext {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][string]$Drive)
    if ("$($Context.Unsure)") { return $false }
    if ($Drive -eq 'compiled') { return $true }
    if ($Drive -eq 'system-drive') { return ("$($Context.Kind)" -eq 'service' -and -not "$($Context.Wrapper)") }
    return $false
}

# Severity and confidence of one location a standard user can plant in:
#   HIGH, Confirmed, boundary=true   a privileged process reads it for sure (the file is the one it
#                                    reads by default, on a drive it lands on for sure)
#   HIGH, Inferred                   a privileged process uses the library but reading this place
#                                    rests on an assumption, or the services, tasks or COM
#                                    registrations were not all read (loader-lookup=incomplete)
#   MEDIUM                           no privileged process found: whoever runs the program reads what
#                                    another user put there. Confirmed when the read is sure.
#   -Lead (ENGINESDIR, MODULESDIR)   MEDIUM with a privileged or unknown loader, LOW without, always
#                                    Inferred: only an engine or provider loaded by name comes from there.
#   -Stock  the grant is the one Windows sets in that place (the root of a drive, a ProgramData
#           subfolder): INFO while no privileged process was found, also when the lookup was not
#           complete. A privileged process grades it like any other grant.
function Get-TcpkOpenSslGrade {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Sure, [Parameter(Mandatory)]$All, [bool]$Proven, [switch]$Lead, [bool]$Stock)
    $open = (-not $All.Privileged -and -not (Test-TcpkLoaderLookupComplete -Loader $All))
    $ldr = $All
    $sev = 'MEDIUM'; $conf = 'Inferred'; $boundary = $false
    if ($Lead) {
        if (-not $All.Privileged -and -not $open) { $sev = 'LOW' }
        if (-not $All.Privileged -and $Stock) { $sev = 'INFO' }
    } elseif ($Sure.Privileged -and $Proven) {
        $ldr = $Sure; $sev = 'HIGH'; $conf = 'Confirmed'; $boundary = $true
    } elseif ($All.Privileged) {
        $sev = 'HIGH'
    } elseif ($Stock) {
        $sev = 'INFO'; if ($Proven) { $conf = 'Confirmed' }
    } elseif ($open) {
        $sev = 'HIGH'
    } elseif ($Proven) {
        $conf = 'Confirmed'
    }
    $ev = @("loader=$($ldr.Token)", "loader-class=$($ldr.Class)", "loader-host=$($ldr.HostToken)")
    if ($open) { $ev += 'loader-lookup=incomplete' }
    if ($boundary) { $ev += 'boundary=true' }
    $note = Format-TcpkLoaderText -Loader $ldr
    if ($All.Privileged -and -not $boundary) {
        $note = "Loader context: $($All.Token). That the process reads this place rests on an assumption stated above, so no privilege boundary is claimed."
    } elseif ($open -and $sev -eq 'HIGH') {
        $note += ' Severity stays HIGH for that reason, as a lead; it is MEDIUM when nothing privileged uses the library.'
    }
    [pscustomobject]@{ Severity = $sev; Confidence = $conf; Boundary = $boundary; Evidence = $ev; Note = $note; Loader = $ldr }
}
