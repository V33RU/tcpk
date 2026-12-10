#requires -Version 5.1
# What a service runs when its own image is only a wrapper: the program NSSM, srvany or WinSW starts, with
# its start directory and environment, and a DLL in a rundll32 or regsvr32 command. No findings are
# created here. Used by the host index (_DllLoader.ps1) and Test-TcpkServicePayload.
#
#   Read-TcpkServicePayloads        all services -> payload records, programs into the map of the index
#   Get-TcpkTargetServicePayloads   the records that belong to the audited tree
#   Get-TcpkServicePayloadState     can a wrapper run a program of the tree that is not known?
#   Get-TcpkServicePathText         the PATH a service or its wrapper sets for the program
#
# WRAPPER FACTS, from the documentation of each wrapper
#   NSSM, srvany  Services\<name>\Parameters holds Application (the program), AppParameters and
#                 AppDirectory (start directory; NSSM: the directory of the program when empty). NSSM also
#                 AppEnvironment (REG_MULTI_SZ, replaces the environment) and AppEnvironmentExtra (added
#                 to it, a name given there wins).
#                 Whether srvany reads AppEnvironment depends on the version, so a PATH there is listed as
#                 not evaluated.
#   WinSW         <wrapper name>.xml beside the wrapper, or the .xml given on its command line: <service>
#                 with <id> (the service name), <executable>, <workingdirectory> (the directory of the
#                 wrapper when empty) and <env name= value=>. %BASE% is the directory of the wrapper.
#   The wrapper starts the program with its own token, so the program runs under the service account.
# Documented for the service control manager: the REG_MULTI_SZ value Environment of the service key is
# added to the environment of the service process.
# A wrapper is recognised by its file name or its version resource. Parameters\Application of an image
# that is neither could belong to the program itself, so it is a lead and gets no loader context.

$script:TcpkServicesKey = 'HKLM\SYSTEM\CurrentControlSet\Services'
$script:TcpkWrapperXmlMax = 1MB

# Name fields of the version resource, '' when there is none. A function of its own for the tests.
function Get-TcpkImageVersionText {
    param([Parameter(Mandatory)][string]$Path)
    try {
        $v = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
        return "$($v.ProductName) | $($v.FileDescription) | $($v.OriginalFilename) | $($v.InternalName)"
    } catch {
        Write-Verbose "version resource of $Path not read: $($_.Exception.Message)"
        return ''
    }
}

# 'nssm', 'srvany' or '' for an image with Parameters\Application.
#   -Local  the image is on a local volume and may be opened
function Get-TcpkServiceWrapperKind {
    param([AllowEmptyString()][string]$Image, [switch]$Local)
    $leaf = Get-TcpkWinPathLeaf $Image
    if ($leaf -match '(?i)^nssm[-_.]?(32|64|x86|x64|win32|win64)?(\.exe)?$') { return 'nssm' }
    if ($leaf -match '(?i)^srvany(-ng)?(\.exe)?$') { return 'srvany' }
    if (-not $Local) { return '' }
    $t = Get-TcpkImageVersionText -Path $Image
    if ($t -match '(?i)\bnssm\b|non-sucking service manager') { return 'nssm' }
    if ($t -match '(?i)\bsrvany\b') { return 'srvany' }
    return ''
}

# A WinSW configuration as { Id; Executable; StartIn; Arguments; Env }, $null when the file is another
# kind of XML. Throws when it cannot be read. No DTD is processed and nothing is fetched.
function Read-TcpkWinswConfig {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    if ((New-Object System.IO.FileInfo($Path)).Length -gt $script:TcpkWrapperXmlMax) { throw "larger than $($script:TcpkWrapperXmlMax) bytes" }
    $set = New-Object System.Xml.XmlReaderSettings
    $set.DtdProcessing = [System.Xml.DtdProcessing]::Ignore
    $set.XmlResolver = $null
    $doc = New-Object System.Xml.XmlDocument
    $doc.XmlResolver = $null
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $rd = [System.Xml.XmlReader]::Create($fs, $set)
        $doc.Load($rd)
    } finally { $fs.Dispose() }
    $top = $doc.DocumentElement
    if (-not $top -or $top.LocalName -ine 'service') { return $null }
    $text = @{}
    $env2 = New-Object 'System.Collections.Generic.List[object]'
    foreach ($n in $top.ChildNodes) {
        if ($n.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
        $name = $n.LocalName.ToLowerInvariant()
        if ($name -eq 'env') { $env2.Add([pscustomobject]@{ Name = $n.GetAttribute('name'); Value = $n.GetAttribute('value') }) }
        else { $text[$name] = "$($n.InnerText)".Trim() }
    }
    if (-not $text['executable']) { return $null }
    $argText = "$($text['startarguments'])"
    if (-not $argText) { $argText = "$($text['arguments'])" }
    [pscustomobject]@{ Id = "$($text['id'])"; Executable = $text['executable']; StartIn = "$($text['workingdirectory'])"; Arguments = $argText; Env = $env2.ToArray() }
}

# The configuration file of a WinSW wrapper, '' when there is none: the .xml on the command line, or the
# one named like the wrapper. Only a file on a local volume is looked for.
#   -Links  directory -> is it reached without a share, filled here
function Find-TcpkWinswConfig {
    param([Parameter(Mandatory)][string]$Image, [AllowEmptyString()][string]$CommandLine = '', [Parameter(Mandatory)][hashtable]$Links)
    $cand = @()
    $m = [regex]::Match($CommandLine, '(?i)(?:"(?<f>[^"]+\.xml)"|(?<=\s)(?<f>[A-Za-z]:\\[^"\s]+\.xml))')
    if ($m.Success) { $cand += $m.Groups['f'].Value }
    $cand += [regex]::Replace($Image, '(?i)\.exe$', '') + '.xml'
    foreach ($f in $cand) {
        $r = Resolve-TcpkServiceDllPath -Raw $f -Kind 'ExpandString'
        if ($r.Status -ne 'local') { continue }
        $dk = $r.Dir.ToLowerInvariant()
        if (-not $Links.ContainsKey($dk)) { $Links[$dk] = [bool](Get-TcpkServiceDllRemoteLink -Path ($r.Dir.TrimEnd('\') + '\tcpk-probe.xml')) }
        if ($Links[$dk]) { continue }
        if (-not (Get-TcpkServiceDllRemoteLink -Path $r.Path) -and (Test-TcpkLoadPointFile $r.Path)) { return $r.Path }
    }
    return ''
}

# The account a service runs under, from its own key: { Account; Class; Error }. $null for a service that
# is disabled or runs with the token of the user who is logged on.
function Get-TcpkServicePayloadAccount {
    param([Parameter(Mandatory)][string]$Name)
    $k = Read-TcpkRegKeyRaw -Key "$($script:TcpkServicesKey)\$Name" -ValueName @('Type', 'Start', 'ObjectName')
    if (-not $k.Ok) { return [pscustomobject]@{ Account = ''; Class = ''; Error = "$($k.Error)" } }
    $c = Get-TcpkServiceDllContext -ServiceName $Name -KeyRead $k -HostInfo $null
    if (-not $c.Privileged -or @('auto', 'demand') -notcontains $c.Start) { return $null }
    return [pscustomobject]@{ Account = $c.Account; Class = $c.Class; Error = '' }
}

# The programs wrappers start, and the DLLs service commands load.
#   -Services     { Name; PathName; Image }, disabled services left out (Add-TcpkLoaderServices)
#   -Map          program map of the host index; a program whose start is established is added
#   -DllCommands  list of the host index for rundll32 and regsvr32 (_CommandDll.ps1)
# Writes one record per wrapper { Service; Account; Class; Wrapper = nssm|srvany|winsw|''; WrapperImage;
# Config; ConfigKind = key|file; Program; Status; StartIn; Env; EnvReplaced; Overrides; Unsure; Error }.
# Status is that of Resolve-TcpkServiceDllPath. Error: what was not read; the program is then not known.
# A service in svchost.exe has no wrapper and costs no read.
function Read-TcpkServicePayloads {
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Services = @(), [Parameter(Mandatory)][hashtable]$Map, [Parameter(Mandatory)][AllowEmptyCollection()]$DllCommands)
    $links = @{}
    $oic = [System.StringComparison]::OrdinalIgnoreCase
    foreach ($s in $Services) {
        $line = "$($s.PathName)"
        if (-not $line.Trim() -or $line.IndexOf('svchost.exe', $oic) -ge 0) { continue }
        if (Test-TcpkDllHostText $line) {
            $cut = Split-TcpkLoadPointCommand -Command "$((Expand-TcpkLoaderEnvString -Value $line -Identity 'system').Value)"
            if (Resolve-TcpkCommandDll -Image $cut.Image -Arguments $cut.Arguments) {
                $who = Get-TcpkServicePayloadAccount -Name $s.Name
                if ($who -and $who.Error) { $DllCommands.Add((New-TcpkDllCommand -Source 'service' -How 'command' -Name $s.Name -Problem "service key not read: $($who.Error)")) }
                elseif ($who) { $DllCommands.Add((New-TcpkDllCommand -Source 'service' -How 'command' -Name $s.Name -Account $who.Account -Class $who.Class -Image $cut.Image -Arguments $cut.Arguments)) }
                continue
            }
        }
        $img = "$($s.Image)"
        $at = Resolve-TcpkServiceDllPath -Raw $img -Kind 'ExpandString'
        $rec = [pscustomobject]@{
            Service = "$($s.Name)"; Account = ''; Class = ''; Wrapper = ''; WrapperImage = $img; Config = ''; ConfigKind = ''
            Program = ''; Status = ''; StartIn = ''; Env = @(); EnvReplaced = $false; Overrides = @{}; Unsure = ''; Error = ''
        }
        $raw = ''
        $argText = ''
        $key = "$($script:TcpkServicesKey)\$($s.Name)\Parameters"
        $par = Read-TcpkRegKeyRaw -Key $key -ValueName @('Application', 'AppParameters', 'AppDirectory', 'AppEnvironment', 'AppEnvironmentExtra')
        $app = $null
        if ($par.Ok) { $app = Get-TcpkServiceDllRegValue -Read $par -Name 'Application' }
        if (-not $par.Ok -or ($app -and "$($app.Value)".Trim())) {
            $rec.Wrapper = Get-TcpkServiceWrapperKind -Image $img -Local:($at.Status -eq 'local' -and -not (Get-TcpkServiceDllRemoteLink -Path $at.Path))
        }
        if (-not $par.Ok) { $rec.Error = "$key ($($par.Error))"; $rec; continue }
        if ($app -and "$($app.Value)".Trim()) {
            if (-not $rec.Wrapper) { $rec.Unsure = 'image-not-recognised-as-a-wrapper' }
            $rec.Config = $key
            $rec.ConfigKind = 'key'
            $raw = "$($app.Value)"
            $val = { param([string]$N) $v = Get-TcpkServiceDllRegValue -Read $par -Name $N; if ($v) { $v.Value } }
            $argText = "$(& $val 'AppParameters')"
            $rec.StartIn = "$(& $val 'AppDirectory')".Trim()
            $own = @(& $val 'AppEnvironment')
            $rec.EnvReplaced = ($rec.Wrapper -ne 'srvany' -and @($own | Where-Object { "$_".Trim() }).Count -gt 0)
            $rec.Env = @(@($own) + @(& $val 'AppEnvironmentExtra') | ForEach-Object { ConvertFrom-TcpkEnvAssignment -Text "$_" } | Where-Object { $_ })
        } else {
            if ($at.Status -ne 'local') { continue }
            $xml = Find-TcpkWinswConfig -Image $at.Path -CommandLine $line -Links $links
            if (-not $xml) { continue }
            $cfg = $null
            try { $cfg = Read-TcpkWinswConfig -Path $xml } catch { $rec.Config = $xml; $rec.Error = "$xml ($($_.Exception.Message))"; $rec; continue }
            if (-not $cfg) { continue }
            $rec.Wrapper = 'winsw'
            $rec.Config = $xml
            $rec.ConfigKind = 'file'
            if ($cfg.Id -and $cfg.Id -ine $s.Name) { $rec.Unsure = 'configuration-names-another-service' }
            $raw = $cfg.Executable
            $argText = $cfg.Arguments
            $rec.StartIn = $cfg.StartIn
            $rec.Env = @($cfg.Env)
            $rec.Overrides = @{ BASE = $at.Dir; SERVICE_ID = "$($s.Name)"; WINSW_EXECUTABLE = $at.Path }
        }
        $who = Get-TcpkServicePayloadAccount -Name $s.Name
        if (-not $who) { continue }
        if ($who.Error) { $rec.Error = "$($script:TcpkServicesKey)\$($s.Name) ($($who.Error))"; $rec; continue }
        $rec.Account = $who.Account
        $rec.Class = $who.Class

        $x = Expand-TcpkLoaderEnvString -Value $raw.Trim().Trim('"').Trim() -Identity $who.Class -Overrides $rec.Overrides
        $prog = "$($x.Value)"
        if (-not $x.Complete) { $rec.Program = $prog; $rec.Status = 'unresolved-variable'; $rec; continue }
        # CreateProcess appends .exe to a name without an extension.
        if ((Get-TcpkWinPathLeaf $prog).IndexOf('.') -lt 0) { $prog = "$prog.exe" }
        $argOut = "$((Expand-TcpkLoaderEnvString -Value $argText -Identity $who.Class -Overrides $rec.Overrides).Value)"
        $dirOut = "$((Expand-TcpkLoaderEnvString -Value $rec.StartIn -Identity $who.Class -Overrides $rec.Overrides).Value)"
        if (-not $rec.Unsure -and (Test-TcpkDllHostText $prog)) {
            $DllCommands.Add((New-TcpkDllCommand -Source 'service' -How 'command' -Name $s.Name -Account $who.Account -Class $who.Class -Image $prog -Arguments $argOut -StartIn $dirOut -Wrapper $rec.Wrapper))
        }
        $f = Resolve-TcpkServiceDllPath -Raw $prog -Kind 'ExpandString'
        if ($f.Status -eq 'unrooted' -and $at.Status -eq 'local' -and $prog.IndexOfAny([char[]]@('\', '/', ':')) -lt 0) {
            # Documented for CreateProcess: a bare name is looked for in the directory of the program
            # that starts it first.
            $near = $at.Dir.TrimEnd('\') + '\' + $prog
            if (-not (Get-TcpkServiceDllRemoteLink -Path $near) -and (Test-TcpkLoadPointFile $near)) { $f = Resolve-TcpkServiceDllPath -Raw $near -Kind 'ExpandString' }
        }
        $rec.Program = "$($f.Path)"
        $rec.Status = "$($f.Status)"
        $rec.StartIn = $dirOut
        if ($rec.Status -eq 'local' -and -not $rec.Unsure) {
            Add-TcpkLoaderEntry -Map $Map -Key (ConvertTo-TcpkLoaderKey $rec.Program) `
                -Context (New-TcpkLoaderContext -Kind 'service' -Name $rec.Service -Account $rec.Account -Class $rec.Class -Wrapper $rec.Wrapper)
        }
        $rec
    }
}

# The wrapper records whose wrapper, configuration or program is in the audited tree, with the paths in
# their long form and InTree = { Wrapper; Config; Program }.
function Get-TcpkTargetServicePayloads {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$HostIndex, [AllowEmptyCollection()][object[]]$Names = @())
    if (-not $HostIndex.PSObject.Properties['Payloads']) { return }
    foreach ($p in @($HostIndex.Payloads)) {
        if (-not $p) { continue }
        $w = ConvertTo-TcpkTreePath -Path $p.WrapperImage -Names $Names
        $g = ConvertTo-TcpkTreePath -Path $p.Program -Names $Names
        $c = ''
        if ($p.ConfigKind -eq 'file') { $c = ConvertTo-TcpkTreePath -Path $p.Config -Names $Names }
        if (-not $w -and -not $g -and -not $c) { continue }
        [pscustomobject]@{ Record = $p; Wrapper = $w; Program = $g; Config = $c }
    }
}

# 'evaluated', or 'partial' when a wrapper can run a program of the audited tree that the host index does
# not have: its configuration was not read, or it names the program without a directory or with a variable
# that has no value here, and the tree has a program of that name.
#   -Payloads  records of Read-TcpkServicePayloads. A service that is no wrapper starts its own image, so
#              its refused Parameters key hides nothing
#   -Programs  the programs in the tree
function Get-TcpkServicePayloadState {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][object[]]$Payloads = @(), [AllowEmptyCollection()][string[]]$Programs = @())
    $leaves = @($Programs | ForEach-Object { Get-TcpkWinPathLeaf $_ })
    foreach ($p in @($Payloads | Where-Object { $_ -and -not $_.Unsure })) {
        $open = ($p.Error -and ($p.Wrapper -or $p.Config))
        if (-not $p.Error -and @('unresolved-variable', 'unrooted') -contains "$($p.Status)") {
            $leaf = Get-TcpkWinPathLeaf "$($p.Program)"
            $open = ($leaves -contains $leaf -or $leaves -contains "$leaf.exe")
        }
        if ($open) {
            Write-Verbose "loader context: the program of service $($p.Service) is not known ($($p.Error)$($p.Status))"
            return 'partial'
        }
    }
    return 'evaluated'
}

# The PATH a service program gets beyond the machine PATH.
#   -Service  service name
#   -Record   wrapper record when the program is started by a wrapper, $null otherwise
#   -Open     takes the key that was not read
# Returns [pscustomobject]@{ Text; From; Expands; Overrides }, $null when neither sets PATH. Expands:
# %VAR% in the text is replaced. The service control manager is not known to do that.
function Get-TcpkServicePathText {
    param([Parameter(Mandatory)][string]$Service, [AllowNull()]$Record, [Parameter(Mandatory)][AllowEmptyCollection()]$Open)
    if ($Record) {
        $own = @($Record.Env | Where-Object { $_ -and "$($_.Name)" -ieq 'PATH' } | Select-Object -Last 1)
        if ($own.Count -and $Record.Wrapper -eq 'srvany') { $Open.Add("PATH of service $Service (AppEnvironment of srvany, which not every version reads)"); return $null }
        if ($own.Count) { return [pscustomobject]@{ Text = "$($own[0].Value)"; From = "$($Record.Wrapper)-environment"; Expands = $true; Overrides = $Record.Overrides } }
        if ($Record.EnvReplaced) { return $null }
    }
    $e = Get-TcpkServiceEnvironment -ServiceName $Service
    if (-not $e.Ok) { $Open.Add("environment of service $Service ($($e.Error))"); return $null }
    if ($e.Found -and $e.Note) { $Open.Add("environment of service $Service ($($e.Note))"); return $null }
    $v = @($e.Vars | Where-Object { $_.Effective -and "$($_.Name)" -ieq 'PATH' } | Select-Object -Last 1)
    if (-not $v.Count) { return $null }
    return [pscustomobject]@{ Text = "$($v[0].Value)"; From = 'service-environment'; Expands = $false; Overrides = $null }
}
