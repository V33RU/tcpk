#requires -Version 5.1
# PowerShell profile locations and the files an existing profile pulls in. Used by
# Test-TcpkPwshProfileAcl. No findings live here.

# The profile files Windows PowerShell 5.1 and PowerShell 7 read at host start.
# Writes one record per file: Scope; Path; HostDir. HostDir is the PowerShell install
# directory an all-users profile sits in: when it does not exist, no host reads that profile.
# It is empty for a per-user profile.
function Get-TcpkPwshProfileSlots {
    [CmdletBinding()]
    param()
    $mk = {
        param([string]$Scope, [string]$Dir, [string]$Leaf, [bool]$PerUser)
        $hd = ''
        if (-not $PerUser) { $hd = $Dir }
        [pscustomobject]@{ Scope = $Scope; Path = [System.IO.Path]::Combine($Dir, $Leaf); HostDir = $hd }
    }
    $all = 'profile.ps1'
    $cur = 'Microsoft.PowerShell_profile.ps1'
    if ($env:WINDIR) {
        $w64 = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0'
        $w32 = Join-Path $env:WINDIR 'SysWOW64\WindowsPowerShell\v1.0'
        & $mk 'AllUsers/AllHosts (5.1 x64)'    $w64 $all $false
        & $mk 'AllUsers/CurrentHost (5.1 x64)' $w64 $cur $false
        & $mk 'AllUsers/AllHosts (5.1 x86)'    $w32 $all $false
    }
    # PowerShell 7 has an x64 and an x86 install; each ships an AllHosts profile and a
    # CurrentHost twin (Microsoft.PowerShell_profile.ps1).
    foreach ($r in @(@{ Arch = 'x64'; Root = $env:ProgramFiles }, @{ Arch = 'x86'; Root = ${env:ProgramFiles(x86)} })) {
        if (-not $r.Root) { continue }
        $d = Join-Path $r.Root 'PowerShell\7'
        & $mk "AllUsers/AllHosts (7.x $($r.Arch))"    $d $all $false
        & $mk "AllUsers/CurrentHost (7.x $($r.Arch))" $d $cur $false
    }
    # The user's real Documents folder. With OneDrive Known Folder Move this is
    # %OneDrive%\Documents, not %USERPROFILE%\Documents, so both roots are listed.
    $docs = New-Object 'System.Collections.Generic.List[string]'
    try {
        $md = [Environment]::GetFolderPath('MyDocuments')
        if ($md) { $docs.Add($md) }
    } catch { Write-Verbose "Get-TcpkPwshProfileSlots: MyDocuments not resolved: $($_.Exception.Message)" }
    if ($env:USERPROFILE) {
        $legacy = Join-Path $env:USERPROFILE 'Documents'
        if ((Test-Path -LiteralPath $legacy) -and -not ($docs -contains $legacy)) { $docs.Add($legacy) }
    }
    foreach ($d in $docs) {
        $v5 = Join-Path $d 'WindowsPowerShell'
        $v7 = Join-Path $d 'PowerShell'
        & $mk "CurrentUser (5.1) under $d"             $v5 $all $true
        & $mk "CurrentUser (5.1 CurrentHost) under $d" $v5 $cur $true
        & $mk "CurrentUser (7.x) under $d"             $v7 $all $true
        & $mk "CurrentUser (7.x CurrentHost) under $d" $v7 $cur $true
    }
}

# The local absolute paths a profile dot-sources or imports, read from its text. Only a literal
# path that is the first argument is taken: named parameters, lists, variables, subexpressions and bare module
# names are skipped, because their value is not in the text. A relative path is skipped too: it
# resolves against the current directory of the session, which the file does not tell. So is a
# UNC path: the ACL that decides is on another host.
# Whether the line is reached when the profile runs is not evaluated.
# Writes one path per reference.
function Get-TcpkPwshProfileRefs {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    $body = ''
    try { $body = [System.IO.File]::ReadAllText($Path) } catch {
        Write-Verbose "Get-TcpkPwshProfileRefs: '$Path' not read: $($_.Exception.Message)"
        return
    }
    if (-not $body) { return }
    foreach ($m in [regex]::Matches($body, '(?im)^[ \t]*(?:\.|Import-Module)[ \t]+([^\r\n]+)\r?$')) {
        $tail = $m.Groups[1].Value.Trim()
        # Comma: a list of modules. The value of anything that starts with -, $, ( or & is not in the text.
        if ($tail -match '^[-\$\(&]' -or $tail -match ',') { continue }
        $ref = ''
        if ($tail -match "^'([^']+)'") {
            $ref = $matches[1]
        } else {
            if ($tail -match '^"([^"]+)"') { $ref = $matches[1] } elseif ($tail -match '^([^\s;]+)') { $ref = $matches[1] }
            # PowerShell expands $name and the backtick everywhere except in single quotes.
            if ($ref -match '[\$`]') { continue }
        }
        if (-not $ref) { continue }
        if (-not (Test-TcpkLocalRootedPath $ref)) {
            Write-Verbose "Get-TcpkPwshProfileRefs: '$ref' in '$Path' is not a local absolute path; skipped"
            continue
        }
        $ref
    }
}
