function Test-TcpkMsBuildExec {
<#
.SYNOPSIS
    A63. Build-time code execution in MSBuild build-logic files (.props/.targets) and
    project files. A referenced NuGet package auto-imports its `build/` *.props and
    *.targets into every consuming project, so an `Exec`, an inline compiled task, a
    `DownloadFile`, or an external task assembly in one of those files runs whenever a
    project restores or builds the package.

.DESCRIPTION
    MSBuild evaluates and runs build logic shipped as XML. NuGet auto-imports a package's
    `<id>.props` / `<id>.targets` from its `build/`, `buildTransitive/`,
    `buildMultiTargeting/` or `buildCrossTargeting/` folder into any project that references
    the package. A `Directory.Build.props` / `Directory.Build.targets` is auto-imported into
    every project under its directory tree. Code in those files therefore executes at
    build / restore time with the developer's (or CI agent's) privileges, before any of the
    product's own code runs. That is the supply-chain teeth: compromise a build-logic file
    and you run on every machine that builds against it.

    Constructs this flags:

      msbuild.inline-code-task     MEDIUM  A `<UsingTask TaskFactory="CodeTaskFactory">` or
                                           `RoslynCodeTaskFactory` with inline `<Code>`:
                                           arbitrary C#/VB compiled and run at build. Flagged
                                           in any MSBuild file (uncommon in benign build
                                           logic). CWE-94, CWE-829.
      msbuild.download-at-build    MEDIUM  A `DownloadFile` task: remote bytes pulled into the
                                           build. Flagged in any MSBuild file. CWE-829,
                                           CWE-494.
      msbuild.external-task-assembly MEDIUM/LOW  A `<UsingTask AssemblyFile="...">` loads a
                                           task assembly by path (not an `AssemblyName` from
                                           the GAC) and runs its code at build. MEDIUM when
                                           the file is a package auto-import, else LOW.
                                           CWE-427, CWE-829.
      msbuild.build-exec           MEDIUM/LOW  An `<Exec Command="...">` in an auto-importable
                                           build-logic file (*.props / *.targets / *.tasks).
                                           MEDIUM when the file is a package auto-import (runs
                                           in every consumer), else LOW. CWE-78, CWE-829.
                                           NOT emitted for ordinary project files (.csproj and
                                           the like), where a build step is normal and the
                                           author controls it.

    All findings are Confirmed: the construct is present in the file verbatim, and the
    evidence carries the command / task / url. Whether a given command is malicious is a
    human call -- the finding states the execution surface, not a verdict on intent.

.PARAMETER Path
    Install / source directory, or a single MSBuild file.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return }

    $buildLike = @('.props', '.targets', '.tasks', '.overridetasks')
    $projLike  = @('.csproj', '.vbproj', '.fsproj', '.proj')
    $wanted    = $buildLike + $projLike

    $files = @()
    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }
    if ($item.PSIsContainer) {
        try {
            $files = @(Get-ChildItem -LiteralPath $Path -Recurse -File -ErrorAction SilentlyContinue |
                       Where-Object { $_.Extension.ToLowerInvariant() -in $wanted -and $_.Length -lt 2097152 })
        } catch { return }
    } elseif ($item.Extension.ToLowerInvariant() -in $wanted -and $item.Length -lt 2097152) {
        $files = @($item)
    }
    if ($files.Count -eq 0) { return }

    # Cap a value for evidence so a long command / url does not bloat the report.
    $cap = {
        param($s)
        $s = ("$s" -replace '\s+', ' ').Trim()
        if ($s.Length -gt 160) { $s.Substring(0, 157) + '...' } else { $s }
    }

    foreach ($f in $files) {
        $ext = $f.Extension.ToLowerInvariant()
        $isBuildLike = $ext -in $buildLike
        # NuGet auto-imports <id>.props / <id>.targets from a package build* folder into every
        # consumer; Directory.Build.props / .targets auto-imports into a whole tree.
        $autoImport = ($f.FullName -match '(?i)[\\/](build|buildTransitive|buildMultiTargeting|buildCrossTargeting)[\\/][^\\/]+\.(props|targets)$') -or
                      ($f.Name -match '(?i)^Directory\.Build\.(props|targets)$')

        $doc = $null
        try {
            $settings = New-Object System.Xml.XmlReaderSettings
            $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
            $settings.XmlResolver = $null
            $xr = [System.Xml.XmlReader]::Create($f.FullName, $settings)
            try {
                $doc = New-Object System.Xml.XmlDocument
                $doc.XmlResolver = $null
                $doc.Load($xr)
            } finally { $xr.Close() }
        } catch { continue }

        $root = $doc.DocumentElement
        if (-not $root -or $root.LocalName -ne 'Project') { continue }

        $where = if ($autoImport) { ' (auto-imported into every consuming project)' } else { '' }

        # ---- inline compiled task (CodeTaskFactory / RoslynCodeTaskFactory) --------------
        foreach ($ut in $doc.SelectNodes("//*[local-name()='UsingTask']")) {
            $factory = "$($ut.GetAttribute('TaskFactory'))"
            $taskName = "$($ut.GetAttribute('TaskName'))"
            $asmFile = "$($ut.GetAttribute('AssemblyFile'))"
            if ($factory -match '(?i)CodeTaskFactory') {
                New-TcpkFinding -Module 'discovery' -RuleId 'msbuild.inline-code-task' `
                    -Severity 'MEDIUM' -Confidence 'Confirmed' `
                    -Title "$($f.Name) compiles and runs an inline MSBuild task at build time (task=$taskName)" `
                    -File $f.FullName -Evidence "<UsingTask TaskName='$taskName' TaskFactory='$factory'>$where" `
                    -Cwe @('CWE-94', 'CWE-829') `
                    -Description ("The file registers an inline code task via $factory. MSBuild compiles the " +
                        'embedded <Code> and runs it at build / restore time with the building user''s privileges. ' +
                        'In an auto-imported build-logic file this executes in every project that references the ' +
                        'package or sits under the directory, before any product code runs, which makes it a ' +
                        'supply-chain execution surface. Read the <Code> block and confirm what it does.') `
                    -Fix 'Remove the inline code task from shipped build logic, or replace it with a reviewed, signed task assembly whose source is in the repository. Build logic that runs on every consumer should be auditable, not inline-compiled.'
            }
            elseif ($asmFile) {
                $sev = if ($autoImport) { 'MEDIUM' } else { 'LOW' }
                New-TcpkFinding -Module 'discovery' -RuleId 'msbuild.external-task-assembly' `
                    -Severity $sev -Confidence 'Confirmed' `
                    -Title "$($f.Name) loads an external MSBuild task assembly by path (task=$taskName)" `
                    -File $f.FullName -Evidence ("<UsingTask TaskName='$taskName' AssemblyFile='" + (& $cap $asmFile) + "'>$where") `
                    -Cwe @('CWE-427', 'CWE-829') `
                    -Description ('The file loads a task assembly by file path and runs its code at build time. ' +
                        'If the path is relative, or resolves to a location a lower-privileged user can write, the ' +
                        'task that runs is whatever sits there when the build runs' + $where.TrimEnd('.') + '. ' +
                        'An AssemblyName from the GAC would not carry this planting risk.') `
                    -Fix 'Load build tasks from a fixed, non-writable, integrity-checked location, or register them by AssemblyName. Pin the assembly and verify its signature in the build.'
            }
        }

        # ---- DownloadFile task (remote bytes into the build) ------------------------------
        foreach ($dl in $doc.SelectNodes("//*[local-name()='DownloadFile']")) {
            $url = "$($dl.GetAttribute('SourceUrl'))"
            if (-not $url) { continue }
            New-TcpkFinding -Module 'discovery' -RuleId 'msbuild.download-at-build' `
                -Severity 'MEDIUM' -Confidence 'Confirmed' `
                -Title "$($f.Name) downloads a remote file at build time" `
                -File $f.FullName -Evidence ("<DownloadFile SourceUrl='" + (& $cap $url) + "'>$where") `
                -Cwe @('CWE-829', 'CWE-494') `
                -Description ('The build pulls bytes from a remote URL at build / restore time. Whatever that URL ' +
                    'serves when the build runs becomes part of the build -- a moved, compromised, or MITM''d ' +
                    'endpoint feeds attacker content into the output' + $where.TrimEnd('.') + '. A downloaded ' +
                    'script or tool that a later target runs turns this into direct build-time code execution.') `
                -Fix 'Vendor the dependency into the repository or a trusted internal feed with a pinned hash, instead of fetching it at build. If a fetch is unavoidable, verify a known hash of the downloaded file before using it.'
        }

        # ---- Exec in an auto-importable build-logic file ----------------------------------
        if ($isBuildLike) {
            foreach ($ex in $doc.SelectNodes("//*[local-name()='Exec']")) {
                $cmd = "$($ex.GetAttribute('Command'))"
                if (-not $cmd) { continue }
                $sev = if ($autoImport) { 'MEDIUM' } else { 'LOW' }
                New-TcpkFinding -Module 'discovery' -RuleId 'msbuild.build-exec' `
                    -Severity $sev -Confidence 'Confirmed' `
                    -Title "$($f.Name) runs a shell command at build time via MSBuild Exec" `
                    -File $f.FullName -Evidence ("<Exec Command='" + (& $cap $cmd) + "'>$where") `
                    -Cwe @('CWE-78', 'CWE-829') `
                    -Description ('An Exec task runs a shell command during build / restore. Flagged here because ' +
                        'the command sits in an auto-importable build-logic file (*.props / *.targets / *.tasks)' +
                        $where.TrimEnd('.') + ', so it runs for consumers who never wrote it, not only for the ' +
                        'author''s own build. Read the command and confirm it, its arguments, and anything it ' +
                        'invokes are trusted.') `
                    -Fix 'Keep build-time commands out of shipped, auto-imported build logic where practical. If a command must run on consumers, make it minimal, auditable, and free of any path or input a lower-privileged user controls.'
            }
        }
    }
}
