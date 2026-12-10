# Write access that a permission list gives to one named standard user instead of a group.
#
# The shared rules (_AceMasks.ps1) count groups every standard user is in. A program installed into the
# profile of one user names only that user, SYSTEM and Administrators. When a service or task of another
# account loads a DLL from there, that user decides what the account runs, and no group is involved.
#
# The question is only asked for a file or directory that a process of another account loads from. In
# every other case the user changes nothing but his own programs.
#
# WHO COUNTS. An enabled local account that is not a member of the local Administrators group. Both are
# read on this host. Local accounts cannot be in domain groups and a local group cannot contain another
# one, so the direct members of Administrators are the whole answer for them. For a domain or Entra
# account it is not: it can be an administrator through a group this host does not list. Such an account
# is named in the result and decides nothing.
#
# The rights are judged by Resolve-TcpkLowPrivAccess and Resolve-TcpkFileReplace. They know groups only,
# so the entries of the user are handed over as entries of INTERACTIVE, a group he is in when he is
# logged on. That also adds what the groups give him and takes off what they deny him.
#
# Not counted: the right of an owner to change the permissions, and accounts in a local group.

$script:TcpkLocalUserCache = $null

# SIDs of the direct members of the local Administrators group. Throws when one cannot be read: an
# administrator that is missing from the list would count as a standard user.
function Read-TcpkAdministratorSids {
    [CmdletBinding()]
    param()
    $name = ([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544').Translate([System.Security.Principal.NTAccount]).Value
    $name = $name.Substring($name.LastIndexOf('\') + 1)
    $group = [ADSI]"WinNT://$env:COMPUTERNAME/$name,group"
    foreach ($m in @($group.psbase.Invoke('Members'))) {
        $raw = $m.GetType().InvokeMember('objectSid', [System.Reflection.BindingFlags]::GetProperty, $null, $m, $null)
        (New-Object System.Security.Principal.SecurityIdentifier -ArgumentList @([byte[]]$raw, 0)).Value
    }
}

# The local accounts of this host: { Ok; Standard = SID -> name; Other = SID -> $true; Error }.
#   Standard  enabled and not an administrator
#   Other     the other local accounts
# Ok=$false: not read, so no account is known to be a standard user.
function Get-TcpkLocalUsers {
    [CmdletBinding()]
    param()
    if ($null -ne $script:TcpkLocalUserCache) { return $script:TcpkLocalUserCache }
    $res = [pscustomobject]@{ Ok = $false; Standard = @{}; Other = @{}; Error = '' }
    if (-not (Test-TcpkDllResolveOnWindows)) { $res.Error = 'not-windows'; return $res }
    try {
        $admins = @(Read-TcpkAdministratorSids)
        if (-not $admins.Count) { throw 'the Administrators group has no members' }
        foreach ($u in @(Get-TcpkCimSafe -ClassName Win32_UserAccount -Filter 'LocalAccount=TRUE' -Property @('SID', 'Name', 'Disabled') -Strict)) {
            if (-not $u -or -not "$($u.SID)") { continue }
            if ($u.Disabled -or $admins -contains "$($u.SID)") { $res.Other["$($u.SID)"] = $true } else { $res.Standard["$($u.SID)"] = "$($u.Name)" }
        }
        $res.Ok = $true
    } catch {
        $res.Error = "$($_.Exception.Message)"
        Write-Verbose "Get-TcpkLocalUsers: local accounts or the members of Administrators not read: $($res.Error)"
    }
    $script:TcpkLocalUserCache = $res
    return $res
}

# Is this account the one a loader context runs as?
function Test-TcpkContextIsUser {
    param($Context, [string]$Sid, [string]$Name)
    # A task has its run level behind the account (Add-TcpkLoaderTasks).
    $a = ("$($Context.Account)" -replace ' \((highest|limited)\)$', '').Trim()
    if (-not $a) { return $false }
    if ($a -eq $Sid) { return $true }
    $leaf = $a.Substring($a.LastIndexOf('\') + 1)
    $at = $leaf.IndexOf('@')
    if ($at -gt 0) { $leaf = $leaf.Substring(0, $at) }
    return ($leaf -ieq $Name)
}

# Which named accounts can plant in a directory, or replace a file, that the given contexts load from?
#   -Dir       the directory
#   -File      an existing file in it: can its content be replaced? Without it: can a file be added?
#   -Contexts  the loader contexts. SYSTEM and service accounts count; an elevation manifest does not,
#              because it runs the program of a user with the account somebody types in
# Returns { Ok; User; Sid; Contexts; Unknown }:
#   User      a standard user who can, '' when there is none; Contexts are those he is not himself
#   Unknown   accounts that can, and of which it is not known whether they are standard users
#   Ok        $false when the permissions were not read
function Get-TcpkNamedUserWrite {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Dir,
        [AllowEmptyString()][string]$File = '',
        [AllowEmptyCollection()][object[]]$Contexts = @()
    )
    $res = [pscustomobject]@{ Ok = $true; User = ''; Sid = ''; Contexts = @(); Unknown = @() }
    $ctx = @($Contexts | Where-Object { $_ -and @('system', 'service-account') -contains "$($_.Class)" })
    if (-not $ctx.Count -or -not $Dir) { return $res }
    $d = Get-TcpkFileAceList -Path $Dir
    $f = [pscustomobject]@{ Ok = $true; Aces = @() }
    if ($File) { $f = Get-TcpkFileAceList -Path $File }
    if (-not $d.Ok -or -not $f.Ok) { $res.Ok = $false; return $res }
    $sids = @(@($d.Aces) + @($f.Aces) | Where-Object { $_ -and "$($_.Type)" -eq 'allow' -and "$($_.Sid)" -match '^(S-1-5-21-\d+-\d+-\d+-\d{4,10}|S-1-12-1-[\d-]+)$' } |
        ForEach-Object { "$($_.Sid)" } | Select-Object -Unique)
    if (-not $sids.Count) { return $res }
    $local = Get-TcpkLocalUsers
    $unknown = New-Object 'System.Collections.Generic.List[string]'
    foreach ($sid in $sids) {
        if ($local.Other.ContainsKey($sid)) { continue }
        $as = {
            param($Aces)
            foreach ($a in @($Aces)) {
                if (-not $a) { continue }
                if ("$($a.Sid)" -ne $sid) { $a; continue }
                [pscustomobject]@{ Type = $a.Type; Sid = 'S-1-5-4'; Mask = $a.Mask; InheritOnly = $a.InheritOnly }
            }
        }
        $can = $false
        if ($File) {
            $can = @(Resolve-TcpkFileReplace -FileAces @(& $as $f.Aces) -DirAces @(& $as $d.Aces) |
                Where-Object { $_.Sid -eq 'S-1-5-4' -and ($_.Overwrite -or $_.ViaDir -or $_.ViaDelete) }).Count -gt 0
        } else {
            $r = (Resolve-TcpkLowPrivAccess -Aces @(& $as $d.Aces))['S-1-5-4']
            # FILE_ADD_FILE, WRITE_DAC, WRITE_OWNER
            $can = ($null -ne $r -and ($r.Own -band 0x000C0002) -ne 0)
        }
        if (-not $can) { continue }
        $name = ''
        if ($local.Standard.ContainsKey($sid)) { $name = "$($local.Standard[$sid])" }
        if (-not $name) {
            if (@($ctx | Where-Object { -not (Test-TcpkContextIsUser $_ $sid (Get-TcpkWinPathLeaf (Get-TcpkSidDisplayName $sid))) }).Count) { $unknown.Add((Get-TcpkSidDisplayName $sid)) }
            continue
        }
        $others = @($ctx | Where-Object { -not (Test-TcpkContextIsUser $_ $sid $name) })
        if (-not $others.Count -or $res.User) { continue }
        $res.User = $name
        $res.Sid = $sid
        $res.Contexts = $others
    }
    $res.Unknown = $unknown.ToArray()
    return $res
}
