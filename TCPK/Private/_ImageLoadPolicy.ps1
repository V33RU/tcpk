#requires -Version 5.1
# Image-load mitigations Windows applies to an exe from process start, read from Image File
# Execution Options (IFEO) as Get-ProcessMitigation decodes them.
#
#   MicrosoftSignedOnly     the process loads only images signed by Microsoft (or the Store when
#                           that is allowed), so a DLL a standard user plants does not load
#   PreferSystem32          a name that exists in System32 is taken from there before the
#                           application directory
#   BlockRemoteImageLoads   no image from a share
#   BlockLowLabelImageLoads no image with a low integrity label. A file planted by a standard user
#                           has a medium label, so this one changes nothing here
#
# IFEO is keyed by the exe file name only. Another product with the same file name (update.exe) has
# the same entry, and the entry describes this host, not every machine the application runs on. So
# it is read only for exes inside the audited tree, it lowers a lead and never removes one, and the
# finding says where the policy came from. An entry split by path (UseFilter) is not credited.
#
# The setting is read for static analysis. A policy the program sets for itself at run time is
# not seen here.

$script:TcpkImageLoadPolicyCache    = @{}
$script:TcpkImporterLoadPolicyCache = @{}
$script:TcpkIfeoKey = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'

# Get-ProcessMitigation for one exe name. A function of its own so tests can supply the object.
# Throws when the cmdlet is missing or fails.
function Read-TcpkIfeoMitigation {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name)
    if (-not (Get-Command Get-ProcessMitigation -ErrorAction SilentlyContinue)) { throw 'Get-ProcessMitigation is not available' }
    Get-ProcessMitigation -Name $Name -ErrorAction Stop
}

# The image-load policy of one exe name. $null when none is configured, or off Windows. Otherwise
# { Read; MicrosoftSignedOnly; PreferSystem32; NoRemoteImages; NoLowLabelImages; Error }.
# Read=$false: an entry is there, or may be, and it was not decoded. Nothing is credited then.
function Get-TcpkImageLoadPolicy {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$ImagePath)
    if (-not $ImagePath -or -not (Test-TcpkDllResolveOnWindows)) { return $null }
    $leaf = ''
    try { $leaf = [System.IO.Path]::GetFileName($ImagePath) } catch { $leaf = '' }
    if (-not (Test-TcpkPlainName -Name $leaf)) { return $null }
    $key = $leaf.ToLowerInvariant()
    if ($script:TcpkImageLoadPolicyCache.ContainsKey($key)) { return $script:TcpkImageLoadPolicyCache[$key] }

    $r = [pscustomobject]@{ Read = $false; MicrosoftSignedOnly = $false; PreferSystem32 = $false; NoRemoteImages = $false; NoLowLabelImages = $false; Error = '' }
    # The raw value is only a gate: most exes have no entry and the cmdlet is slow.
    $raw = Read-TcpkRegKeyRaw -Key "$($script:TcpkIfeoKey)\$leaf" -View '64' -ValueName @('MitigationOptions', 'UseFilter')
    if (-not $raw.Ok) {
        if ("$($raw.Error)" -eq 'not-windows') { $r = $null } else { $r.Error = "IFEO entry not read: $($raw.Error)" }
    } elseif (-not $raw.Exists) {
        $r = $null
    } else {
        $opt = @($raw.Values | Where-Object { "$($_.Name)" -ieq 'MitigationOptions' })
        $flt = @($raw.Values | Where-Object { "$($_.Name)" -ieq 'UseFilter' -and "$($_.Value)" -ne '0' })
        if ($flt.Count) {
            $r.Error = 'IFEO entry is split by path'
        } elseif (-not $opt.Count) {
            $r = $null
        } else {
            $on = { param($group, $name) $v = $null; if ($group -and $group.PSObject.Properties[$name]) { $v = $group.PSObject.Properties[$name].Value }; return ("$v" -ieq 'ON' -or "$v" -ieq 'True') }
            try {
                $m = @(Read-TcpkIfeoMitigation -Name $leaf)
                if ($m.Count -ne 1 -or $null -eq $m[0]) { throw "$($m.Count) policies returned" }
                $sig = $m[0].PSObject.Properties['BinarySignature']
                $img = $m[0].PSObject.Properties['ImageLoad']
                if (-not $sig -or -not $img) { throw 'policy object has no BinarySignature or ImageLoad part' }
                $r.MicrosoftSignedOnly = [bool](& $on $sig.Value 'MicrosoftSignedOnly')
                $r.PreferSystem32      = [bool](& $on $img.Value 'PreferSystem32')
                $r.NoRemoteImages      = [bool](& $on $img.Value 'BlockRemoteImageLoads')
                $r.NoLowLabelImages    = [bool](& $on $img.Value 'BlockLowLabelImageLoads')
                $r.Read = $true
            } catch {
                $r.Error = "IFEO policy not decoded: $($_.Exception.Message)"
            }
        }
    }
    if ($r -and $r.Error) { Write-Verbose "image-load policy of ${leaf}: $($r.Error)" }
    $script:TcpkImageLoadPolicyCache[$key] = $r
    return $r
}

# The policy that holds in every process known to load an importer: { MicrosoftSignedOnly;
# PreferSystem32; NoRemoteImages; Token }. One exe without a policy means the plant still loads
# there, so a setting counts only when all of them have it. Token is the Evidence value, '' when
# there is nothing to say, 'not-read(<exe>)' when an entry could not be decoded.
function Get-TcpkImporterImageLoadPolicy {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][AllowNull()][string]$ImporterPath,
        [AllowEmptyString()][AllowNull()][string]$Root
    )
    $none = [pscustomobject]@{ MicrosoftSignedOnly = $false; PreferSystem32 = $false; NoRemoteImages = $false; Token = '' }
    if (-not $ImporterPath -or -not (Test-TcpkDllResolveOnWindows)) { return $none }
    $ck = "$ImporterPath|$Root".ToLowerInvariant()
    if ($script:TcpkImporterLoadPolicyCache.ContainsKey($ck)) { return $script:TcpkImporterLoadPolicyCache[$ck] }
    $r = $none
    $exes = @((Get-TcpkImporterProcessImages -ImporterPath $ImporterPath -Root $Root).Paths)
    if ($exes.Count) {
        $pols = New-Object 'System.Collections.Generic.List[object]'
        $bad = ''
        foreach ($e in $exes) {
            $one = Get-TcpkImageLoadPolicy -ImagePath $e
            if ($one -and -not $one.Read -and -not $bad) { $bad = [System.IO.Path]::GetFileName($e) }
            if ($one -and $one.Read) { $pols.Add($one) }
        }
        $all = ($pols.Count -eq $exes.Count)
        $has = { param($name) return ($all -and @($pols.ToArray() | Where-Object { -not $_.$name }).Count -eq 0) }
        $r = [pscustomobject]@{
            MicrosoftSignedOnly = [bool](& $has 'MicrosoftSignedOnly')
            PreferSystem32      = [bool](& $has 'PreferSystem32')
            NoRemoteImages      = [bool](& $has 'NoRemoteImages')
            Token               = ''
        }
        $parts = @()
        if ($r.MicrosoftSignedOnly) { $parts += 'ms-signed-only' }
        if ($r.PreferSystem32) { $parts += 'prefer-system32' }
        if ($r.NoRemoteImages) { $parts += 'no-remote' }
        if ($parts.Count) { $r.Token = "$($parts -join ',')(ifeo)" }
        elseif ($bad) { $r.Token = "not-read($($bad -replace '[,;|=]', '_'))" }
    }
    $script:TcpkImporterLoadPolicyCache[$ck] = $r
    return $r
}
