#requires -Version 5.1
# Test-TcpkAppPaths: the program an App Paths entry names, and the directories of its Path value. The
# host is the model of TaskDllTargets.Tests.ps1.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force
    # Exercise the exact SID regardless of the OS language or account lookup availability.
    Mock Get-TcpkSidDisplayName -ModuleName TCPK { param($Sid) $Sid }
    $tok = $null; $err = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Split-Path $PSCommandPath -Parent) 'TaskDllTargets.Tests.ps1'), [ref]$tok, [ref]$err)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-LaunchHost' }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))
    $script:App = 'C:\Program Files\Acme Suite'
    $script:Exe = "$($script:App)\acme.exe"
    $script:Lib = 'C:\AcmeLib'
    $script:Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\App Paths'
    $script:User = 'HKCU\Software\Microsoft\Windows\CurrentVersion\App Paths'
    $script:Ghost = @{ $script:Exe = @(@{ Name = 'tcpkghost.dll' }) }
    # One entry, acme.exe. -Values are the values of its key ('' is the default value).
    function Entry([hashtable]$Values = @{}, [hashtable]$More = @{}) {
        $v = @{ '' = $script:Exe }
        foreach ($k in $Values.Keys) { $v[$k] = $Values[$k] }
        $h = @{ Files = @($script:Exe, "$($script:Lib)\x.txt"); Reg = @{ "$($script:Key)\acme.exe" = $v }; Names = $script:Ghost }
        foreach ($k in $More.Keys) { $h[$k] = $More[$k] }
        return $h
    }
    function Invoke-Chk([hashtable]$H, [string[]]$Terms = @('acme'), [string]$Path = $script:App) {
        @(Invoke-LaunchHost -H $H -Arg @($Terms, $Path) -Block { param($t, $x) Test-TcpkAppPaths -NameLike $t -Path $x })
    }
    function Get-Rules([object[]]$F) { (@($F | Where-Object { $_ } | ForEach-Object { "$($_.RuleId)".Replace('app-paths.', '') + ":$($_.Severity):$($_.Confidence)" } | Sort-Object) -join ' ') }
    $script:Info = 'entry:INFO:Confirmed'
    $script:Skip = 'not-evaluated:INFO:Skipped'
}

Describe 'A program behind a link to a share, with a Path value' {
    It 'is named and not read: linked <Kind>' -ForEach @(@{ Kind = 'file'; L = 'C:\Program Files\Acme Suite\acme.exe' }, @{ Kind = 'directory'; L = 'C:\Program Files\Acme Suite' }) {
        $r = @(Invoke-LaunchHost -H (Entry @{ '' = "`"$($script:Exe)`""; Path = 'C:\AcmeLib' } @{ Links = @{ $L = '\\srv\share\x' }; Acl = @{ $script:Lib = 'full' } }) -Arg @($script:App) -Block {
            param($x)
            Mock Read-TcpkPe { $script:TT.Opened.Add("image $Path") }
            Mock Get-TcpkPeExecutionLevel { $script:TT.Opened.Add("manifest $Path"); '' }
            Test-TcpkAppPaths -NameLike @('acme') -Path $x
        })
        Get-Rules $r | Should -Be "$($script:Info) $($script:Skip)"
        @($script:Opened | Where-Object { $_ -like '*acme.exe' }).Count | Should -Be 0
    }
}

Describe 'The program an App Paths entry names' {
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'a program only administrators write'; Want = 'entry:INFO:Confirmed' }
        @{ Case = 'a program Users can write'; Acl = @{ 'C:\Program Files\Acme Suite\acme.exe' = 'full' }; Want = 'entry:HIGH:Confirmed'; Ev = 'file=replaceable; writable-by=\S*S-1-5-32-545' }
        @{ Case = 'no DACL on the program'; Acl = @{ 'C:\Program Files\Acme Suite\acme.exe' = 'null' }; Want = 'entry:HIGH:Confirmed'; Ev = 'S-1-1-0' }
        # Creating files beside a program does not replace it.
        @{ Case = 'a directory that takes new files'; Acl = @{ 'C:\Program Files\Acme Suite' = 'add' }; Want = 'entry:INFO:Confirmed' }
        @{ Case = 'permissions that were not read'; Acl = @{ 'C:\Program Files\Acme Suite\acme.exe' = 'unread'; 'C:\Program Files\Acme Suite' = 'unread' }; Want = 'entry:INFO:Confirmed not-evaluated:INFO:Skipped'; Ev = 'permissions=not-evaluated' }
        @{ Case = 'a missing program in a protected directory'; V = 'C:\Program Files\Acme Suite\gone.exe'; Want = 'entry:INFO:Confirmed' }
        @{ Case = 'a missing program in an open directory'; V = 'C:\Program Files\Acme Suite\gone.exe'; Acl = @{ 'C:\Program Files\Acme Suite' = 'add' }; Want = 'entry:HIGH:Confirmed'; Ev = 'file=missing' }
        @{ Case = 'a quoted value'; V = '"C:\Program Files\Acme Suite\acme.exe"'; Acl = @{ 'C:\Program Files\Acme Suite\acme.exe' = 'full' }; Want = 'entry:HIGH:Confirmed' }
        @{ Case = 'a value with a variable'; V = @{ Kind = 'ExpandString'; Value = '%ProgramFiles%\Acme Suite\acme.exe' }; Acl = @{ 'C:\Program Files\Acme Suite\acme.exe' = 'full' }; Want = 'entry:HIGH:Confirmed' }
        @{ Case = 'the short name of the directory'; V = 'C:\PROGRA~1\ACMESU~1\acme.exe'; Acl = @{ 'C:\PROGRA~1\ACMESU~1\acme.exe' = 'full' }; Want = 'entry:HIGH:Confirmed'; Files = 'C:\PROGRA~1\ACMESU~1\acme.exe' }
        @{ Case = 'a program of somebody else with a matching name'; V = 'C:\Other\acme.exe'; Acl = @{ 'C:\Other\acme.exe' = 'full' }; Files = 'C:\Other\acme.exe'; Want = 'entry:INFO:Confirmed'; Ev = 'file=replaceable' }
        @{ Case = 'a program on a share'; V = '\\srv\share\acme.exe'; Want = 'entry:INFO:Confirmed'; Ev = 'permissions=not-evaluated' }
        @{ Case = 'a program on a mapped drive'; V = 'S:\acme.exe'; Want = 'entry:INFO:Confirmed'; Ev = 'permissions=not-evaluated' }
        @{ Case = 'an entry without a program'; V = ''; Want = '' }
    ) {
        $h = Entry @{} @{ Acl = $Acl }
        if ($null -ne $V) { $h.Reg["$($script:Key)\acme.exe"][''] = $V }
        if ($Files) { $h.Files += $Files }
        $r = @(Invoke-Chk $h)
        Get-Rules $r | Should -Be $Want
        if ($Ev) { "$(@($r | Where-Object { $_.RuleId -eq 'app-paths.entry' })[0].Evidence)" | Should -Match $Ev }
        @($script:Opened | Where-Object { $_ -match '^(\\\\|S:)' }).Count | Should -Be 0
    }
    It 'keeps the title and the registry path of the record' {
        $r = @(Invoke-Chk (Entry @{} @{ Acl = @{ $script:Exe = 'full' } }))
        $r[0].Title | Should -Be "App Paths: acme.exe -> $($script:Exe) (target writable by non-admin)"
        $r[0].File | Should -Be 'Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\App Paths\acme.exe'
        $r[0].Subject | Should -Be $r[0].File
        $r[0].Evidence | Should -BeLike "target=$($script:Exe); item=file; file=replaceable; *"
        $r[0].AttributionBasis | Should -Be 'established-footprint'
    }
    It 'takes an entry under another name when its program is in the tree, and leaves out the rest' {
        $h = Entry
        $h.Reg = @{ "$($script:Key)\viewer.exe" = @{ '' = $script:Exe }; "$($script:Key)\winword.exe" = @{ '' = 'C:\Program Files\Office\winword.exe' } }
        @(Invoke-Chk $h | ForEach-Object { $_.Title }) | Should -Be @("App Paths: viewer.exe -> $($script:Exe)")
        @(Invoke-Chk $h @() ).Count | Should -Be 2 -Because 'without a name every entry is listed'
    }
    It 'reads both views and lists an equal entry once' {
        $h = Entry
        @(Invoke-Chk $h).Count | Should -Be 1
        $h.Reg = @{ "64|$($script:Key)\acme.exe" = @{ '' = $script:Exe }; "32|$($script:Key)\acme.exe" = @{ '' = 'C:\Program Files (x86)\Acme\acme.exe' } }
        $r = @(Invoke-Chk $h)
        $r.Count | Should -Be 2
        $r[1].File | Should -Match 'WOW6432Node'
    }
    It 'a program in the profile of the user is no finding' {
        $p = 'C:\Users\me\AppData\Local\Acme'
        $h = Entry
        $h.Files = @("$p\acme.exe")
        $h.Reg = @{ "$($script:User)\acme.exe" = @{ '' = "$p\acme.exe"; Path = 'C:\Users\me\AppData\Local\Acme\lib;C:\AcmeLib' } }
        $h.Acl = @{ $script:Lib = 'add' }
        $h.Names = @{ "$p\acme.exe" = @(@{ Name = 'tcpkghost.dll' }) }
        Get-Rules (Invoke-Chk $h -Path $p) | Should -Be $script:Info -Because 'the Path value of HKCU acts for the same user only'
    }
    It 'names what was not read: <Case>' -ForEach @(
        @{ Case = 'the key'; Reg = '' }
        @{ Case = 'an entry'; Reg = '\other.exe' }
    ) {
        $h = Entry
        $h.Reg["$($script:Key)$Reg"] = '!denied'
        $r = @(Invoke-Chk $h | Where-Object { $_.RuleId -eq 'app-paths.not-evaluated' })
        $r.Count | Should -Be 1
        $r[0].Evidence | Should -Match ([regex]::Escape("$($script:Key)$Reg (access-denied)"))
    }
    It 'ties nothing to a system-wide directory' {
        $r = Invoke-Chk (Entry @{ Path = $script:Lib } @{ Acl = @{ $script:Exe = 'full'; $script:Lib = 'add' } }) -Path 'C:\Program Files'
        Get-Rules $r | Should -Be "$($script:Info) $($script:Skip)"
    }
    It 'returns nothing off Windows' {
        @(Invoke-Chk (Entry @{} @{ Off = $true; Acl = @{ $script:Exe = 'full' } })).Count | Should -Be 0
    }
}

Describe 'The Path value of an App Paths entry' {
    It '<Case>: <Want>' -ForEach @(
        @{ Case = 'a directory Users can write'; P = 'C:\AcmeLib'; Want = 'path-plant:MEDIUM:Confirmed'; Ev = '^names=tcpkghost.dll; imported-by=acme.exe; search-dir=C:\\AcmeLib; writable-by=' }
        @{ Case = 'the second directory of the list'; P = 'C:\Windows;"C:\AcmeLib\"'; Want = 'path-plant:MEDIUM:Confirmed' }
        @{ Case = 'a protected directory'; P = 'C:\AcmeLib'; Acl = @{ 'C:\AcmeLib' = 'read' }; Want = '' }
        @{ Case = 'no Path value'; P = ''; Want = '' }
        @{ Case = 'the directory of the program'; P = 'C:\Program Files\Acme Suite'; Acl = @{ 'C:\Program Files\Acme Suite' = 'add' }; Want = '' }
        @{ Case = 'a subdirectory of Program Files'; P = 'C:\Program Files\Acme Suite\lib'; Want = '' }
        @{ Case = 'System32'; P = 'C:\Windows\System32'; Want = '' }
        @{ Case = 'a directory without a DACL'; P = 'C:\AcmeLib'; Acl = @{ 'C:\AcmeLib' = 'null' }; Want = 'path-plant:MEDIUM:Confirmed' }
        @{ Case = 'permissions that were not read'; P = 'C:\AcmeLib'; Acl = @{ 'C:\AcmeLib' = 'unread' }; Want = 'not-evaluated:INFO:Skipped' }
        @{ Case = 'no name gets to PATH'; P = 'C:\AcmeLib'; Imports = @{}; Want = '' }
        # Not settled whether the shell puts the value before or after the machine PATH.
        @{ Case = 'a name the machine PATH holds'; P = 'C:\AcmeLib'; Files = 'C:\Tools\tcpkghost.dll'; Want = '' }
        @{ Case = 'a name an earlier directory holds'; P = 'C:\Safe;C:\AcmeLib'; Files = 'C:\Safe\tcpkghost.dll'; Want = '' }
        @{ Case = 'a DLL in the directory that Users can replace'; P = 'C:\AcmeLib'; Acl = @{ 'C:\AcmeLib' = 'read'; 'C:\AcmeLib\tcpkghost.dll' = 'full' }; Files = 'C:\AcmeLib\tcpkghost.dll'; Want = 'path-plant:MEDIUM:Confirmed'; Ev = '^replaceable=tcpkghost.dll' }
        @{ Case = 'a missing directory under the volume root'; P = 'C:\Gone\lib'; Want = 'path-plant:MEDIUM:Confirmed'; Ev = 'creatable-under=C:\\; .*acl=windows-default' }
        @{ Case = 'a share'; P = '\\srv\share\lib'; Want = 'not-evaluated:INFO:Skipped' }
        @{ Case = 'a share before the directory'; P = '\\srv\share\lib;C:\AcmeLib'; Want = 'not-evaluated:INFO:Skipped path-plant:MEDIUM:Inferred'; Ev = 'unverified=an-earlier-directory-was-not-looked-at' }
        @{ Case = 'a link to a share'; P = 'C:\AcmeLib'; Links = @{ 'C:\AcmeLib' = '\\srv\share\lib' }; Want = 'not-evaluated:INFO:Skipped' }
        @{ Case = 'a mapped drive'; P = 'S:\lib'; Want = 'not-evaluated:INFO:Skipped' }
        @{ Case = 'a per-user variable'; P = @{ Kind = 'ExpandString'; Value = '%LOCALAPPDATA%\Acme' }; Want = 'not-evaluated:INFO:Skipped' }
        @{ Case = 'a variable in a REG_EXPAND_SZ value'; P = @{ Kind = 'ExpandString'; Value = '%SystemDrive%\AcmeLib' }; Want = 'path-plant:MEDIUM:Confirmed' }
        @{ Case = 'a variable in a REG_SZ value'; P = '%SystemDrive%\AcmeLib'; Want = 'path-plant:MEDIUM:Inferred'; Ev = 'unverified=variable-in-the-directory-is-expanded' }
        # The elevated process gets an environment of its own.
        @{ Case = 'a program that asks for an administrator'; P = 'C:\AcmeLib'; Level = 'requireAdministrator'; Want = 'path-plant:MEDIUM:Inferred'; Ev = 'manifest-level=requireAdministrator; unverified=path-value-reaches' }
        @{ Case = 'a program that does not'; P = 'C:\AcmeLib'; Level = 'asInvoker'; Want = 'path-plant:MEDIUM:Confirmed'; Ev = 'manifest-level=asInvoker' }
        @{ Case = 'a delay import the process may take out of PATH'; P = 'C:\AcmeLib'; Imports = @{ 'C:\Program Files\Acme Suite\acme.exe' = @(@{ Name = 'late.dll'; Delay = $true; NoPath = $true }) }; Want = 'path-plant:LOW:Inferred' }
        @{ Case = 'a program that loads Microsoft images only'; P = 'C:\AcmeLib'; Policy = $true; Want = 'path-plant:LOW:Inferred'; Ev = 'image-load-policy=ms-signed-only' }
    ) {
        $h = Entry @{ Path = $P } @{ MachPath = 'C:\Windows\System32;C:\Windows;C:\Tools' }
        $h.Files += 'C:\Tools\x.txt', 'C:\Safe\x.txt', 'C:\Program Files\Acme Suite\lib\x.txt'
        $h.Acl = @{ 'C:\AcmeLib' = 'add' }
        if ($Acl) { $h.Acl = $Acl }
        if ($null -ne $Imports) { $h.Names = $Imports }
        if ($Files) { $h.Files += $Files }
        if ($Links) { $h.Links = $Links }
        if ($Level) { $h.Level = @{ $script:Exe = $Level } }
        $r = @(Invoke-LaunchHost -H $h -Arg @($script:App, [bool]$Policy) -Block {
            param($x, $ms)
            if ($ms) { Mock Get-TcpkImageLoadPolicy { [pscustomobject]@{ Read = $true; MicrosoftSignedOnly = $true } } }
            Test-TcpkAppPaths -NameLike 'acme' -Path $x
        } | Where-Object { $_.RuleId -ne 'app-paths.entry' })
        Get-Rules $r | Should -Be $Want
        if ($Ev) { "$(@($r | Where-Object { $_.RuleId -eq 'app-paths.path-plant' })[0].Evidence)" | Should -Match $Ev }
        foreach ($f in $r) { "$($f.Evidence)" | Should -Not -Match 'boundary=' }
        @($script:Opened | Where-Object { $_ -match '^(\\\\|S:)' }).Count | Should -Be 0
    }
    It 'parses no imports when the value only names the directory of the program' {
        $null = Invoke-Chk (Entry @{ Path = "$($script:App);$($script:App)\" })
        @($script:Asked | Where-Object { $_ -eq 'names' }).Count | Should -Be 0
        $null = Invoke-Chk (Entry @{ Path = "$($script:App);$($script:Lib)" })
        @($script:Asked | Where-Object { $_ -eq 'names' }).Count | Should -Be 1
    }
    It 'one finding per program and directory' {
        $h = Entry @{ Path = $script:Lib } @{ Acl = @{ $script:Lib = 'add'; 'C:\More' = 'add' } }
        $h.Files += 'C:\More\x.txt'
        $h.Reg["$($script:Key)\acme2.exe"] = @{ '' = $script:Exe; Path = $script:Lib }
        $r = @(Invoke-Chk $h | Where-Object { $_.RuleId -eq 'app-paths.path-plant' })
        $r.Count | Should -Be 1
        $r[0].Subject | Should -Be "$($script:Exe)|$($script:Lib)"
        $r[0].File | Should -Be $script:Exe
    }
    It 'nothing for a program outside the tree' {
        $h = Entry @{ '' = 'C:\Other\acme.exe'; Path = $script:Lib } @{ Acl = @{ $script:Lib = 'add' }; Names = @{ 'C:\Other\acme.exe' = @(@{ Name = 'tcpkghost.dll' }) } }
        $h.Files += 'C:\Other\acme.exe'
        Get-Rules (Invoke-Chk $h) | Should -Be $script:Info
    }
}
