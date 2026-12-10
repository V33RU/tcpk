#requires -Version 5.1
# What a .NET Framework configuration file tells the assembly loader, and where the assemblies it
# names are looked for. No findings here: Test-TcpkAppDomainHijack and
# Test-TcpkAssemblyBindingTrust report.
#
# Loader facts, all from Microsoft's .NET Framework documentation, none tried out on this host:
#   * The runtime reads <program>.exe.config when the program starts. .NET (Core) does not read the
#     <runtime> elements used here: it reads *.runtimeconfig.json and *.deps.json.
#   * appDomainManagerAssembly and appDomainManagerType (each with a value attribute, .NET
#     Framework 4 and later) name a class the runtime creates before any code of the program runs.
#     Both are needed; one without the other is ignored.
#   * An assembly is looked for in the global assembly cache (strong-named ones only), at its
#     codeBase, then in the application directory: <name>.dll, <name>\<name>.dll, the same below
#     each privatePath directory, then all of it with .exe.
#   * privatePath names subdirectories of the application directory. Nothing outside is searched.
#   * A codeBase outside the application directory is used for a strong-named assembly only. Its
#     signature is checked, except where the registry lists the assembly for verification skipping.
#     Below the application directory the signature of a fully trusted assembly is not checked.

# An XML file as a document, comments left out. DTDs are ignored and nothing external is fetched.
# The stream is given to the parser, so the declared encoding counts.
# Returns [pscustomobject]@{ Ok; Doc; Error }.
function Read-TcpkXmlFile {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $res = [pscustomobject]@{ Ok = $false; Doc = $null; Error = '' }
    $fs = $null
    $xr = $null
    try {
        $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
        $set = New-Object System.Xml.XmlReaderSettings
        $set.DtdProcessing = [System.Xml.DtdProcessing]::Ignore
        $set.XmlResolver = $null
        $set.IgnoreComments = $true
        $xr = [System.Xml.XmlReader]::Create($fs, $set)
        $doc = New-Object System.Xml.XmlDocument
        $doc.XmlResolver = $null
        $doc.Load($xr)
        $res.Doc = $doc
        $res.Ok = $true
    } catch {
        $e = $_.Exception.GetBaseException()
        if ($e -is [System.Xml.XmlException]) { $res.Error = 'not well-formed XML' } else { $res.Error = "$($e.Message)" }
    } finally {
        if ($xr) { $xr.Close() }
        if ($fs) { $fs.Dispose() }
    }
    return $res
}

# An attribute by name in any letter case, '' when it is absent.
function Get-TcpkXmlAttribute {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Node, [Parameter(Mandatory)][string]$Name)
    # get_Attributes(): .Attributes means something else on an element that has an 'Attributes' child.
    foreach ($a in @($Node.get_Attributes())) { if ($a -and $a.LocalName -ieq $Name) { return "$($a.Value)".Trim() } }
    return ''
}

# The loader settings of one .config file (an application configuration file or machine.config).
# Returns [pscustomobject]@{ Ok; Error; ManagerAssembly; ManagerType; PrivatePath = string[];
# CodeBases = @({ Name; Token; Version; Href }); LoadFromRemoteSources; DeveloperInstallation }.
# Token is '' for an assembly without a strong name. Ok=$false: the file says nothing readable.
function Get-TcpkNetFxConfig {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $res = [pscustomobject]@{
        Ok = $false; Error = ''; ManagerAssembly = ''; ManagerType = ''; PrivatePath = @(); CodeBases = @()
        LoadFromRemoteSources = $false; DeveloperInstallation = $false
    }
    $x = Read-TcpkXmlFile -Path $Path
    if (-not $x.Ok) { $res.Error = $x.Error; return $res }
    $res.Ok = $true
    $rt = "/*[local-name()='configuration']/*[local-name()='runtime']"
    $first = {
        param([string]$Element, [string]$Attribute)
        $n = $x.Doc.SelectSingleNode("$rt/*[local-name()='$Element']")
        if ($n) { return (Get-TcpkXmlAttribute -Node $n -Name $Attribute) }
        return ''
    }
    $res.ManagerAssembly = "$(& $first 'appDomainManagerAssembly' 'value')"
    $res.ManagerType = "$(& $first 'appDomainManagerType' 'value')"
    $res.LoadFromRemoteSources = ("$(& $first 'loadFromRemoteSources' 'enabled')" -ieq 'true')
    $res.DeveloperInstallation = ("$(& $first 'developmentMode' 'developerInstallation')" -ieq 'true')
    $res.PrivatePath = @(foreach ($n in $x.Doc.SelectNodes("$rt/*[local-name()='assemblyBinding']/*[local-name()='probing']")) {
        foreach ($e in (Get-TcpkXmlAttribute -Node $n -Name 'privatePath').Split(';')) { if ($e.Trim()) { $e.Trim() } }
    })
    $res.CodeBases = @(foreach ($d in $x.Doc.SelectNodes("$rt/*[local-name()='assemblyBinding']/*[local-name()='dependentAssembly']")) {
        $id = $d.SelectSingleNode("*[local-name()='assemblyIdentity']")
        $name = ''
        $token = ''
        if ($id) {
            $name = Get-TcpkXmlAttribute -Node $id -Name 'name'
            $token = (Get-TcpkXmlAttribute -Node $id -Name 'publicKeyToken').ToLowerInvariant()
            if ($token -eq 'null') { $token = '' }
        }
        foreach ($c in $d.SelectNodes("*[local-name()='codeBase']")) {
            $href = Get-TcpkXmlAttribute -Node $c -Name 'href'
            if ($href) { [pscustomobject]@{ Name = $name; Token = $token; Version = (Get-TcpkXmlAttribute -Node $c -Name 'version'); Href = $href } }
        }
    })
    return $res
}

# Characters no Windows path holds. [IO.Path]::Combine of .NET Framework throws on them, and one such
# text in one .config file would end the check that reads it.
$script:TcpkNoPathChars = [char[]]'"<>|'

# Does a privatePath entry point outside the application directory? 'bin\..\lib' does not.
function Test-TcpkPrivatePathOutside {
    [CmdletBinding()]
    param([AllowEmptyString()][AllowNull()][string]$Entry)
    $e = "$Entry".Trim().Replace('/', '\')
    if (-not $e) { return $false }
    if ($e.StartsWith('\') -or $e.IndexOf(':') -ge 0) { return $true }
    $depth = 0
    foreach ($s in $e.Split('\')) {
        if ($s -eq '' -or $s -eq '.') { continue }
        if ($s -ne '..') { $depth++; continue }
        $depth--
        if ($depth -lt 0) { return $true }
    }
    return $false
}

# Name, version and public key token of an assembly file. Token '' without a strong name.
# Returns [pscustomobject]@{ Managed; Name; Version; Token; Error }. Managed=$false with Error '':
# the file is no .NET assembly. Error set: the file was not read, which says nothing.
function Get-TcpkAssemblyIdentity {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $res = [pscustomobject]@{ Managed = $false; Name = ''; Version = ''; Token = ''; Error = '' }
    try {
        # A file too short for a PE header: the reflection API has a different error for each way.
        if ((New-Object System.IO.FileInfo($Path)).Length -lt 0x80) { return $res }
        $an = [System.Reflection.AssemblyName]::GetAssemblyName($Path)
        $res.Managed = $true
        $res.Name = "$($an.Name)"
        $res.Version = "$($an.Version)"
        $res.Token = ConvertTo-TcpkTokenText $an.GetPublicKeyToken()
    } catch {
        $e = $_.Exception.GetBaseException()
        # No assembly: .NET Framework says BadImageFormat, .NET says InvalidOperation for a native PE.
        if ($e -isnot [System.BadImageFormatException] -and $e -isnot [System.InvalidOperationException]) { $res.Error = "$($e.Message)" }
    }
    return $res
}

function ConvertTo-TcpkTokenText {
    param([AllowNull()][byte[]]$Token)
    if (-not $Token) { return '' }
    return (@($Token | ForEach-Object { $_.ToString('x2') }) -join '')
}

# Is an exe a .NET Framework program, so that the runtime reads <exe>.config? Not one: a native
# program, the native start program of a .NET (Core) application (a single-file one holds managed
# metadata without being an assembly), an assembly built for another runtime.
# Returns [pscustomobject]@{ NetFx; TargetFramework; Error }. An assembly without a
# TargetFrameworkAttribute was built for .NET Framework before 4.0.
function Get-TcpkNetFxExeInfo {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $res = [pscustomobject]@{ NetFx = $false; TargetFramework = ''; Error = '' }
    $id = Get-TcpkAssemblyIdentity -Path $Path
    $res.Error = $id.Error
    $asm = $null
    if (-not $id.Managed) {
        if ($id.Error) { return $res }
        # The reflection API of .NET refuses metadata that an obfuscator bent and the runtime accepts.
        # A 32-bit or AnyCPU one imports mscoree.dll. A 64-bit one has no import, so Mono.Cecil is asked.
        $info = Read-TcpkPe -Path $Path
        $clr = ($info -and @($info.Imports) -contains 'mscoree.dll')
        if (-not $info -or (-not $clr -and -not $info.IsPE32Plus)) { return $res }
        $asm = Get-TcpkCecilAssembly -DllPath $Path
        if (-not $asm) {
            if ($clr) { $res.Error = 'starts the .NET Framework runtime, but is no assembly that could be read' }
            return $res
        }
    }
    if (Test-Path -LiteralPath ([System.IO.Path]::ChangeExtension($Path, '.runtimeconfig.json'))) { return $res }
    if (-not $asm) { $asm = Get-TcpkCecilAssembly -DllPath $Path }
    if ($asm) {
        foreach ($a in @($asm.CustomAttributes)) {
            if ("$($a.AttributeType.FullName)" -ne 'System.Runtime.Versioning.TargetFrameworkAttribute') { continue }
            $v = @($a.ConstructorArguments)
            if ($v.Count) { $res.TargetFramework = "$($v[0].Value)" }
        }
    }
    $res.NetFx = (-not $res.TargetFramework -or $res.TargetFramework.StartsWith('.NETFramework', [System.StringComparison]::OrdinalIgnoreCase))
    return $res
}

# The file of a strong-named assembly in this host's global assembly cache, '' when it is not there.
function Find-TcpkGacAssembly {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Token, [AllowEmptyString()][string]$Version = '')
    $sr = Get-TcpkLoadPointSystemRoot
    if (-not $sr) { return '' }
    $sep = [System.IO.Path]::DirectorySeparatorChar
    foreach ($base in "$sr${sep}Microsoft.NET${sep}assembly", "$sr${sep}assembly") {
        foreach ($kind in 'GAC_MSIL', 'GAC_64', 'GAC_32', 'GAC') {
            $dir = "$base$sep$kind$sep$Name"
            if (-not [System.IO.Directory]::Exists($dir)) { continue }
            $subs = @()
            try { $subs = @([System.IO.Directory]::GetDirectories($dir)) } catch { Write-Verbose "Find-TcpkGacAssembly: '$dir' was not read: $($_.Exception.Message)" }
            foreach ($s in $subs) {
                # v4.0_1.2.3.4_<culture>_<token>, without the first part in the older cache.
                $part = [System.IO.Path]::GetFileName($s).Split('_')
                if ($part[-1] -ine $Token -or ($Version -and $part -notcontains $Version)) { continue }
                $file = "$s$sep$Name.dll"
                if ([System.IO.File]::Exists($file)) { return $file }
            }
        }
    }
    return ''
}

# The places the runtime looks for an assembly below the application directory, in order.
#   -DisplayName  'Acme.Boot, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null'
# Returns [pscustomobject]@{ Name; Version; Token; Slots = string[]; Error }.
function Get-TcpkAssemblySlots {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$DisplayName,
        [Parameter(Mandatory)][string]$BaseDir,
        [AllowNull()][string[]]$PrivatePath = @()
    )
    $res = [pscustomobject]@{ Name = ''; Version = ''; Token = ''; Slots = @(); Error = '' }
    $an = $null
    try { $an = New-Object System.Reflection.AssemblyName($DisplayName) } catch { $res.Error = 'the assembly name does not parse'; return $res }
    $n = "$($an.Name)"
    if (-not $n -or $n.IndexOfAny([System.IO.Path]::GetInvalidFileNameChars()) -ge 0 -or $n.IndexOfAny([char[]]'\/:') -ge 0) {
        $res.Error = 'the assembly name is no file name'
        return $res
    }
    $res.Name = $n
    $res.Version = "$($an.Version)"
    $res.Token = ConvertTo-TcpkTokenText $an.GetPublicKeyToken()
    $dirs = @($BaseDir) + @(foreach ($e in @($PrivatePath | Where-Object { $_ -and $_.IndexOfAny($script:TcpkNoPathChars) -lt 0 })) {
        if (-not (Test-TcpkPrivatePathOutside $e)) { [System.IO.Path]::Combine($BaseDir, $e.Replace('/', '\').Replace('\', [string][System.IO.Path]::DirectorySeparatorChar)) }
    })
    if ("$($an.CultureName)") { $dirs = @($dirs | ForEach-Object { [System.IO.Path]::Combine($_, "$($an.CultureName)") }) }
    $res.Slots = @(foreach ($ext in '.dll', '.exe') {
        foreach ($dir in $dirs) {
            [System.IO.Path]::Combine($dir, "$n$ext")
            [System.IO.Path]::Combine([System.IO.Path]::Combine($dir, $n), "$n$ext")
        }
    })
    return $res
}

# Can a standard user decide what the runtime loads for this name? Walks the slots up to the first
# file that exists. A slot in front of it that can be created counts: the search stops there first.
# Returns [pscustomobject]@{ State; File; Dir; Present; Grants = string[]; Unread = string[] }. State:
#   replaceable  File is the assembly the runtime loads now, and it can be replaced
#   missing      File is searched before anything that exists, and it can be created
#   protected    File is the assembly the runtime loads, and no standard user decides over it
#   not-found    no slot holds a file and none can be created
#   not-read     like the two above, but an ACL on the way was not read (Unread names it)
# Present: a slot holds a file, so the assembly the program starts with today is one of them.
function Resolve-TcpkAssemblySlotRisk {
    [CmdletBinding()]
    param([AllowNull()][string[]]$Slots = @())
    $all = @($Slots | Where-Object { $_ })
    $there = @($all | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1)
    $res = [pscustomobject]@{ State = 'not-found'; File = ''; Dir = ''; Present = ($there.Count -gt 0); Grants = @(); Unread = @() }
    foreach ($s in $all) {
        $r = Get-TcpkStartedFileRisk -Path $s
        if ($r.Unread) { $res.Unread = @(@($res.Unread) + "$($r.Unread)" | Select-Object -Unique) }
        if ($r.State) { $res.State = $r.State; $res.File = $s; $res.Dir = $r.Dir; $res.Grants = @($r.Grants); return $res }
        if ($there.Count -and $s -eq $there[0]) { $res.State = 'protected'; $res.File = $s; break }
    }
    if ($res.Unread.Count) { $res.State = 'not-read' }
    return $res
}

# Severity, confidence and Evidence tokens for a file that decides which code a program loads.
#   -Sure $false: part of the claim is not measured on this host, so a finding stays a lead.
# A privileged loader makes it HIGH. Without one the code runs as whoever starts the program, and
# the write access is the finding of install-dir.user-writable: INFO. When the services or tasks were
# not all read, "none found" is no result: HIGH as a lead, like the import checks.
function Get-TcpkNetFxLoadGrade {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Loader, [bool]$Sure = $true)
    $res = [pscustomobject]@{ Severity = 'INFO'; Confidence = 'Confirmed'; Evidence = ''; Note = (Format-TcpkLoaderText -Loader $Loader) }
    $ev = "loader=$($Loader.Token); loader-class=$($Loader.Class); loader-host=$($Loader.HostToken)"
    if (-not $Sure) { $res.Confidence = 'Inferred' }
    if ($Loader.Privileged) {
        $res.Severity = 'HIGH'
        if ($Sure) { $ev = "$ev; boundary=true" }
    } elseif (-not (Test-TcpkLoaderLookupComplete -Loader $Loader)) {
        $res.Severity = 'HIGH'
        $res.Confidence = 'Inferred'
        $ev = "$ev; loader-lookup=incomplete"
        $res.Note = "$($res.Note) Severity stays HIGH for that reason, as a lead; it is INFO when no privileged process runs the program."
    }
    $res.Evidence = $ev
    return $res
}

# Entries that switch the strong-name check off on this host: subkeys '<assembly>,<token>' or
# '*,<token>' or '*,*' of StrongName\Verification, in both registry views. An entry with a
# TestPublicKey is checked against that key instead, so it is not one of them.
# Returns [pscustomobject]@{ Ok; Entries = @({ Name; Token; Key; View; UserList }); Error }.
function Get-TcpkStrongNameSkips {
    [CmdletBinding()]
    param()
    $key = 'HKLM\SOFTWARE\Microsoft\StrongName\Verification'
    $res = [pscustomobject]@{ Ok = $true; Entries = @(); Error = '' }
    $res.Entries = @(foreach ($r in @(Get-TcpkRegKeyBothViews -Key $key -IncludeSubKeyNames)) {
        if (-not $r.Ok) { $res.Ok = $false; $res.Error = "$($r.Error)"; continue }
        foreach ($s in @($r.SubKeyNames)) {
            $cut = "$s".LastIndexOf(',')
            if ($cut -lt 1) { continue }
            $view = "$($r.View)"
            if ($view -eq 'both') { $readView = '64' } elseif ($view -eq 'single') { $readView = 'Default' } else { $readView = $view }
            $v = Read-TcpkRegKeyRaw -Key "$key\$s" -View $readView
            if (-not $v.Ok) { $res.Ok = $false; $res.Error = "$($v.Error)"; continue }
            if (@($v.Values | Where-Object { $_.Name -ieq 'TestPublicKey' }).Count) { continue }
            [pscustomobject]@{
                Name = "$s".Substring(0, $cut).Trim(); Token = "$s".Substring($cut + 1).Trim(); Key = "$key\$s"; View = $view
                UserList = [bool]@($v.Values | Where-Object { $_.Name -ieq 'UserList' }).Count
            }
        }
    })
    return $res
}

# The machine.config files of this host that turn the DEVPATH search on.
# Returns [pscustomobject]@{ Active = string[]; Unread = string[] }.
function Get-TcpkDevelopmentModeConfigs {
    [CmdletBinding()]
    param()
    $res = [pscustomobject]@{ Active = @(); Unread = @() }
    $sr = Get-TcpkLoadPointSystemRoot
    if (-not $sr) { return $res }
    $sep = [System.IO.Path]::DirectorySeparatorChar
    foreach ($fw in 'Framework64', 'Framework') {
        foreach ($ver in 'v4.0.30319', 'v2.0.50727') {
            $f = "$sr${sep}Microsoft.NET$sep$fw$sep$ver${sep}Config${sep}machine.config"
            if (-not [System.IO.File]::Exists($f)) { continue }
            $c = Get-TcpkNetFxConfig -Path $f
            if (-not $c.Ok) { $res.Unread += "$f ($($c.Error))" } elseif ($c.DeveloperInstallation) { $res.Active += $f }
        }
    }
    return $res
}

# The .NET Framework programs of the target, as @({ Exe; Loader; Services = string[] }).
function Get-TcpkNetFxPrograms {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $root = Get-TcpkLoadPointRoot $Path
    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        if ($pe.Extension -ne '.exe' -or -not (Get-TcpkNetFxExeInfo -Path $pe.FullName).NetFx) { continue }
        $ldr = Get-TcpkImporterLoaderContext -ImporterPath $pe.FullName -Root $root
        [pscustomobject]@{
            Exe = $pe.FullName; Loader = $ldr
            Services = @($ldr.Contexts | Where-Object { $_.Kind -eq 'service' -and $_.Name } | ForEach-Object { "$($_.Name)" })
        }
    }
}
