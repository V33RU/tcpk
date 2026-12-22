function Test-TcpkDependencyPinning {
<#
.SYNOPSIS
    C30. Unpinned dependency versions and missing lockfile / hash integrity.

.DESCRIPTION
    Dependency confusion (Test-TcpkDependencyConfusion) covers WHICH feed a
    package resolves from. This check covers WHICH VERSION resolves and whether
    its bytes are integrity-checked: a floating version range or a missing
    lockfile means the exact code that ships is decided at install time, not
    pinned in the repo, so a compromised or malicious new release is pulled in
    silently on the next restore.

    Pure manifest parsing (no network, no Windows API), so it runs on any host.

    npm (package.json, node_modules excluded):
      - npm.unpinned-range : a dependency uses a range (^, ~, *, x, ||, -,
        <, >, "latest", or a partial "1" / "1.2") instead of an exact version.
      - npm.no-lockfile    : dependencies are declared but no package-lock.json
        / npm-shrinkwrap.json / yarn.lock / pnpm-lock.yaml sits beside them, so
        the install is not reproducible and carries no integrity hashes.

    pip (requirements*.txt):
      - pip.unpinned-version : a requirement is not pinned with "== <version>".
      - pip.no-hashes        : every requirement is pinned with "==" but the
        file has no "--hash=" entries, so pip does not verify artifact bytes.

    NuGet (*.csproj):
      - nuget.floating-version : a PackageReference Version is a wildcard ("6.*")
        or a version range ("[1.0,2.0)"), so restore picks the version.
      - nuget.no-lockfile      : PackageReference entries exist but no
        packages.lock.json sits beside the project.

    All findings are Confirmed -- the state is read directly from the manifest.

.PARAMETER Path
    Root directory of the application to scan.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path $Path)) { return }

    # --------------------------------------------------------------------- npm
    $pkgFiles = @(Get-ChildItem -Path $Path -Recurse -Filter 'package.json' -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.FullName -notmatch '[\\/]node_modules[\\/]' } |
                    Select-Object -First 40)
    foreach ($pf in $pkgFiles) {
        try { $pkg = Get-Content $pf.FullName -Raw -ErrorAction Stop | ConvertFrom-Json } catch { continue }

        $deps = New-Object 'System.Collections.Generic.List[object]'
        foreach ($sec in 'dependencies','devDependencies','optionalDependencies') {
            if ($pkg.$sec) {
                $pkg.$sec.PSObject.Properties | ForEach-Object {
                    [void]$deps.Add([pscustomobject]@{ Name = $_.Name; Ver = "$($_.Value)".Trim() })
                }
            }
        }
        if ($deps.Count -eq 0) { continue }

        $unpinned = New-Object 'System.Collections.Generic.List[object]'
        foreach ($d in $deps) {
            $v = $d.Ver
            # Non-registry sources (git/url/file/workspace/alias/owner-repo) are out of scope here.
            if ($v -match '^(git|git\+|https?:|file:|link:|workspace:|npm:|github:|portal:)') { continue }
            if ($v -match '^[\w.-]+/[\w.-]+(#.*)?$') { continue }
            # Exact pin: 1.2.3 (optionally =, v, or a -prerelease/+build suffix).
            if ($v -match '^=?v?\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$') { continue }
            # Everything else that carries a range operator or partial version is unpinned.
            if ($v -match '[\^~]|\*|\.x$|\bx\b|\|\||\s-\s|[<>]|^latest$|^\d+$|^\d+\.\d+$|^\s*$') {
                [void]$unpinned.Add($d)
            }
        }
        if ($unpinned.Count -gt 0) {
            $ex = (($unpinned | Select-Object -First 8 | ForEach-Object { "$($_.Name)@$($_.Ver)" }) -join ', ')
            if ($unpinned.Count -gt 8) { $ex += ' ...' }
            New-TcpkFinding -Module 'supply-chain' -RuleId 'npm.unpinned-range' `
                -Severity 'MEDIUM' -Confidence 'Confirmed' `
                -Title "npm dependencies use floating version ranges in $($pf.Name)" `
                -File $pf.FullName -Evidence "Unpinned: $ex" `
                -Cwe @('CWE-1357','CWE-494') `
                -Description ('package.json declares dependencies with version ranges (^, ~, *, ' +
                    '"latest", or a partial version) rather than exact versions. The exact code ' +
                    'installed is then chosen at install time, so a newly published malicious or ' +
                    'compromised release inside the range is pulled in on the next npm install -- ' +
                    'the install is not reproducible and the shipped bytes are not fixed by the repo.') `
                -Fix ('Pin dependencies to exact versions and commit a lockfile; let the lockfile ' +
                    '(not the range) decide versions. Use "npm ci" in CI so the lockfile is enforced.')
        }

        $dir = $pf.DirectoryName
        $hasLock = @('package-lock.json','npm-shrinkwrap.json','yarn.lock','pnpm-lock.yaml') |
                    Where-Object { Test-Path (Join-Path $dir $_) }
        if (-not $hasLock) {
            New-TcpkFinding -Module 'supply-chain' -RuleId 'npm.no-lockfile' `
                -Severity 'MEDIUM' -Confidence 'Confirmed' `
                -Title "npm project has dependencies but no lockfile in $($pf.Name)" `
                -File $pf.FullName -Evidence "No package-lock.json / npm-shrinkwrap.json / yarn.lock / pnpm-lock.yaml beside $($pf.Name)" `
                -Cwe @('CWE-494','CWE-1357') `
                -Description ('The project declares dependencies but ships no lockfile. Without a ' +
                    'lockfile, npm resolves and downloads whatever satisfies each range at install ' +
                    'time with no recorded integrity hash, so the installed tree is neither ' +
                    'reproducible nor byte-verified.') `
                -Fix 'Commit the lockfile (package-lock.json or equivalent) and install with "npm ci" so recorded versions and integrity hashes are enforced.'
        }
    }

    # --------------------------------------------------------------------- pip
    $reqFiles = @(Get-ChildItem -Path $Path -Recurse -Include 'requirements*.txt' -File -ErrorAction SilentlyContinue |
                    Select-Object -First 30)
    foreach ($rf in $reqFiles) {
        $lines = Get-Content $rf.FullName -ErrorAction SilentlyContinue
        if (-not $lines) { continue }

        $specs = New-Object 'System.Collections.Generic.List[string]'
        $unpinned = New-Object 'System.Collections.Generic.List[string]'
        $hasHash = $false
        foreach ($raw in $lines) {
            if ($raw -match '--hash=') { $hasHash = $true }
            $t = ($raw -replace '#.*$', '').Trim()
            if (-not $t) { continue }
            if ($t -match '^-') { continue }                       # options (-r, -e, --index-url, ...)
            $t = ($t -replace '\\\s*$', '').Trim()                 # drop line-continuation backslash
            if (-not $t) { continue }
            $name = (($t -split '[<>=!~ ;\[]')[0]).Trim()
            if (-not $name) { continue }
            [void]$specs.Add($t)
            # Pinned = "== <version>" ; direct URL/VCS refs ("name @ https://...") are out of scope.
            if ($t -notmatch '==\s*[\w.*]' -and $t -notmatch '@\s*(https?|git|file)') { [void]$unpinned.Add($t) }
        }
        if ($specs.Count -eq 0) { continue }

        if ($unpinned.Count -gt 0) {
            $ex = (($unpinned | Select-Object -First 8) -join ', ')
            if ($unpinned.Count -gt 8) { $ex += ' ...' }
            New-TcpkFinding -Module 'supply-chain' -RuleId 'pip.unpinned-version' `
                -Severity 'MEDIUM' -Confidence 'Confirmed' `
                -Title "pip requirements are not pinned to exact versions in $($rf.Name)" `
                -File $rf.FullName -Evidence "Unpinned: $ex" `
                -Cwe @('CWE-1357') `
                -Description ('requirements.txt lists packages without an exact "== version" pin. ' +
                    'pip then installs the newest release that satisfies each specifier at install ' +
                    'time, so a malicious or compromised new version is pulled in automatically and ' +
                    'the build is not reproducible.') `
                -Fix 'Pin every requirement with "== <version>" (pip-compile produces a fully pinned file), and prefer hash-checking mode.'
        }
        elseif (-not $hasHash) {
            New-TcpkFinding -Module 'supply-chain' -RuleId 'pip.no-hashes' `
                -Severity 'LOW' -Confidence 'Confirmed' `
                -Title "pip requirements are version-pinned but have no integrity hashes in $($rf.Name)" `
                -File $rf.FullName -Evidence "Pinned with '==' but no '--hash=' entries present" `
                -Cwe @('CWE-494') `
                -Description ('Every requirement is pinned to an exact version, but the file carries ' +
                    'no "--hash=" entries. Without hashes pip does not verify the downloaded artifact ' +
                    'bytes, so a tampered or re-published file for the pinned version is installed ' +
                    'without detection.') `
                -Fix 'Generate hashes (pip-compile --generate-hashes, or "pip hash") and install with "pip install --require-hashes".'
        }
    }

    # ------------------------------------------------------------------- NuGet
    $csprojs = @(Get-ChildItem -Path $Path -Recurse -Filter '*.csproj' -File -ErrorAction SilentlyContinue |
                   Select-Object -First 40)
    foreach ($cp in $csprojs) {
        try { [xml]$xml = Get-Content $cp.FullName -Raw -ErrorAction Stop } catch { continue }
        $refs = @($xml.SelectNodes('//PackageReference'))
        if ($refs.Count -eq 0) { continue }

        $floating = New-Object 'System.Collections.Generic.List[string]'
        foreach ($r in $refs) {
            $ver = $r.GetAttribute('Version')
            if (-not $ver) { $vn = $r.SelectSingleNode('Version'); if ($vn) { $ver = $vn.InnerText } }
            $ver = "$ver".Trim()
            $inc = $r.GetAttribute('Include'); if (-not $inc) { $inc = $r.GetAttribute('Update') }
            if (-not $ver) { continue }   # no version here (central package management handles it elsewhere)
            # Floating: wildcard (6.*) or an explicit range ([1.0,2.0), (1.0,)).
            if ($ver -match '\*' -or $ver -match '^\s*[\[\(]') {
                [void]$floating.Add("$inc=$ver")
            }
        }
        if ($floating.Count -gt 0) {
            $ex = (($floating | Select-Object -First 8) -join ', ')
            if ($floating.Count -gt 8) { $ex += ' ...' }
            New-TcpkFinding -Module 'supply-chain' -RuleId 'nuget.floating-version' `
                -Severity 'MEDIUM' -Confidence 'Confirmed' `
                -Title "NuGet PackageReference uses a floating version in $($cp.Name)" `
                -File $cp.FullName -Evidence "Floating: $ex" `
                -Cwe @('CWE-1357') `
                -Description ('A PackageReference uses a wildcard ("6.*") or a version range, so ' +
                    '"dotnet restore" selects the version at restore time. A newly published ' +
                    'malicious or compromised release inside the range is then pulled in without ' +
                    'a code change, and the restored version is not reproducible across machines.') `
                -Fix 'Reference exact versions and enable a lockfile (RestorePackagesWithLockFile=true, commit packages.lock.json, restore with --locked-mode).'
        }

        $hasNugetLock = Test-Path (Join-Path $cp.DirectoryName 'packages.lock.json')
        if (-not $hasNugetLock) {
            New-TcpkFinding -Module 'supply-chain' -RuleId 'nuget.no-lockfile' `
                -Severity 'LOW' -Confidence 'Confirmed' `
                -Title "NuGet project has PackageReferences but no lockfile in $($cp.Name)" `
                -File $cp.FullName -Evidence "No packages.lock.json beside $($cp.Name)" `
                -Cwe @('CWE-494') `
                -Description ('The project uses PackageReference but has no packages.lock.json, so ' +
                    'restore is not locked to recorded versions and integrity hashes. Transitive ' +
                    'dependency versions in particular can shift between restores.') `
                -Fix 'Set RestorePackagesWithLockFile=true, commit packages.lock.json, and restore with "dotnet restore --locked-mode".'
        }
    }
}
