function Test-TcpkLoadedModuleSignatures {
<#
.SYNOPSIS
    E02. Authenticode status of every module loaded into the live process.

.DESCRIPTION
    Checks the file of every module of the process, 32-bit and 64-bit, except the program itself and
    the files of a package that its catalog covers.

      loaded.unsigned                MEDIUM   no signature, or one that does not match the file
                                     INFO     a file of Windows, or a signature this host could not check
      loaded.untrusted-signature     MEDIUM   a signature Windows rejects: revoked, expired without a
                                              timestamp, self-signed, unknown root. INFO for Windows files
      loaded.signature-unread        Skipped  modules whose signature was not read. A module that came
                                              from a share is in this list: it is never opened
      loaded.module-list-incomplete  Skipped  the list of modules was not read, or only a part
      loaded.budget-exhausted        Skipped  the time budget of the check ran out

    A file of Windows is one below %SystemRoot%\System32, SysWOW64, WinSxS or Microsoft.NET\Framework*,
    and a precompiled image in %SystemRoot%\assembly\NativeImages_*, which Windows writes unsigned.

.PARAMETER ProcessName
    Name of the running process (no .exe).

.PARAMETER ProcessId
    PID of the running process.

.EXAMPLE
    Test-TcpkLoadedModuleSignatures -ProcessName 'acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ParameterSetName='ByName')][string]$ProcessName,
        [Parameter(Mandatory, ParameterSetName='ById')][int]$ProcessId
    )

    if (-not (Assert-TcpkWindows 'Test-TcpkLoadedModuleSignatures')) { return }

    # Get-AuthenticodeSignature (Microsoft.PowerShell.Security) does not always auto-load in
    # background-job runspaces. The module psm1 imports it eagerly; if it STILL is not present
    # (a genuinely locked-down host), skip honestly with one finding rather than throwing.
    if (-not (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue)) {
        try { Import-Module Microsoft.PowerShell.Security -ErrorAction Stop } catch { }
    }
    if (-not (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue)) {
        New-TcpkFinding -Module 'runtime' -RuleId 'loaded.unsigned' -Severity 'INFO' -Confidence 'Skipped' `
            -Title 'Loaded-module signature check skipped (Microsoft.PowerShell.Security unavailable)' `
            -Evidence 'Get-AuthenticodeSignature could not be loaded in this runspace' `
            -Description 'The Authenticode cmdlet did not load in this session, so live loaded-module signatures were not verified. Re-run from a normal PowerShell host; the on-disk DLL signing matrix (Get-TcpkSigningMatrix) is unaffected.'
        return
    }

    $procs = @(if ($PSCmdlet.ParameterSetName -eq 'ByName') {
        Get-TcpkProcess -ProcessName $ProcessName
    } else {
        Get-TcpkProcess -ProcessId $ProcessId
    })
    # Cache: for each install-dir parent, does it have AppxMetadata\CodeIntegrity.cat?
    # MSIX-internal PEs are catalog-signed; per-PE Authenticode validation will return
    # UnknownError as a false positive. Skip those modules.
    $catCache = @{}
    function _IsMsixCatalogCovered([string]$ModulePath) {
        $start = Get-TcpkWinPathDir $ModulePath
        if ($catCache.ContainsKey($start)) { return $catCache[$start] }
        $covered = $false
        $dir = $start
        while ($dir -and (Test-Path -LiteralPath $dir)) {
            if (Test-Path -LiteralPath (Join-Path $dir 'AppxMetadata\CodeIntegrity.cat')) { $covered = $true; break }
            # MSIX root reached without finding a catalog. Stop walking up.
            if (Test-Path -LiteralPath (Join-Path $dir 'AppxManifest.xml')) { break }
            $parent = [System.IO.Path]::GetDirectoryName($dir)
            if (-not $parent -or $parent -eq $dir) { break }
            $dir = $parent
        }
        $catCache[$start] = $covered
        return $covered
    }

    # This is the heaviest signature loop in the tool: EVERY loaded module of EVERY matched
    # process, and a modern browser or Electron app loads 150-400 of them per process. Each
    # Get-AuthenticodeSignature can trigger a CRL/OCSP fetch, and on a box with no route out
    # (or a black-holing proxy) each of those sits on the WinVerifyTrust network timeout. A
    # few hundred modules times that timeout is a stall measured in hours, from a check whose
    # name never even reached the screen. Budget + heartbeat, same as Test-TcpkSignature.
    $modIdx = 0
    $modTotal = 0
    $work = @(foreach ($p in $procs) {
        if (Test-TcpkCheckBudgetExpired) { break }
        [pscustomobject]@{ Process = $p; List = (Get-TcpkProcessModulePaths -Process $p) }
    })
    $late = $procs.Count - $work.Count      # processes whose modules were not even listed
    foreach ($w in $work) { $modTotal += @($w.List.Modules).Count }
    $osRoots = @(Get-TcpkSystemModuleRoots -Os)
    $drives = Get-TcpkDosDeviceMap
    $sigs = @{}                             # file -> signature, $null for one that was not read

    :proc foreach ($w in $work) {
        $p = $w.Process
        if (-not $w.List.Complete -or $w.List.NoPath) { New-TcpkModuleListFinding -Process $p -List $w.List }
        $unread = New-Object 'System.Collections.Generic.List[string]'
        # The main module (.exe) is already covered by the on-disk authenticode.pe-not-signed
        # finding; re-flagging it here as a "loaded unsigned module" is redundant noise -- exclude it.
        # Dependency DLLs (the genuine hijack/tamper candidates) remain in scope.
        $mainPath = "$(Get-TcpkProcessImagePath -Process $p)"
        foreach ($m in @($w.List.Modules)) {
            if (Test-TcpkCheckBudgetExpired) { break }
            $modIdx++
            Write-TcpkHeartbeat -Component 'Test-TcpkLoadedModuleSignatures' -Index $modIdx -Total $modTotal -Current $m.Name

            if ($mainPath -and $m.Path -eq $mainPath) { continue }
            # Checking a signature opens the file, and opening a file on a share sends the
            # credentials of the scan to whoever runs the server.
            $loc = Resolve-TcpkModuleLocation -Path $m.Path -Device $m.Device -DriveMap $drives
            if ($loc.State -ne 'local') {
                $why = $loc.Why
                if ($loc.State -eq 'network') { $why = "on \\$($loc.Server)\$($loc.Share), not opened" }
                $unread.Add("$($m.Name) ($why)")
                continue
            }
            # The list of a 32-bit process keeps a \\?\ prefix that MainModule drops.
            if ($mainPath -and $loc.File -eq $mainPath) { continue }
            # A 32-bit process can list a module of SysWOW64 as one of System32.
            $file = $loc.File
            if ($loc.OnDisk) { $file = $loc.OnDisk }
            # Skip catalog-covered MSIX-internal modules: per-PE Authenticode is N/A for them.
            if (_IsMsixCatalogCovered $file) { continue }

            if (-not $sigs.ContainsKey($file)) {
                $sigs[$file] = $null
                try { $sigs[$file] = Get-AuthenticodeSignature -LiteralPath $file -ErrorAction Stop } catch {
                    Write-Verbose "Test-TcpkLoadedModuleSignatures: ${file}: $($_.Exception.Message)"
                }
            }
            $sig = $sigs[$file]
            if (-not $sig) { $unread.Add("$($m.Name) (file not read)"); continue }
            if ($sig.Status -eq 'Valid') { continue }
            # By prefix: a directory of the application that is called System32 is not Windows.
            $sysDir = Test-TcpkPathUnderRoots -Path $file -Roots $osRoots
            if ($sig.Status -eq 'UnknownError') {
                # Not a catalog artefact: PowerShell maps most WinVerifyTrust errors here,
                # self-signed, revoked and expired signers included. Same reading as the
                # on-disk check, so one DLL gets one answer.
                $fault = Get-TcpkSignatureFault -Signature $sig
                if ($fault.Kind -notin 'no-signer', 'revocation-unknown') {
                    $cert = $sig.SignerCertificate
                    $codeText = if ($fault.Code) { $fault.Code } else { 'unreadable' }
                    $what = switch ($fault.Kind) {
                        'expired-no-timestamp' { 'an expired signing certificate and no timestamp' }
                        'revoked'              { 'a revoked certificate' }
                        'self-signed'          { 'a self-signed certificate' }
                        default                { 'a certificate chain Windows on the scan host does not trust' }
                    }
                    # A CA-issued chain can fail only because this host is offline and could
                    # not fetch a root or intermediate, so that case is a lead.
                    $conf = if ($fault.Kind -eq 'untrusted-chain') { 'Inferred' } else { 'Confirmed' }
                    New-TcpkFinding -Module 'runtime' -RuleId 'loaded.untrusted-signature' `
                        -Severity $(if ($sysDir) { 'INFO' } else { 'MEDIUM' }) -Confidence $conf `
                        -Title "Loaded module $($m.Name) is signed with $what" `
                        -File $file `
                        -Evidence "PID=$($p.Id) status=UnknownError HRESULT=$codeText; $($sig.StatusMessage); Subject=$($cert.Subject); Issuer=$($cert.Issuer); Thumbprint=$($cert.Thumbprint); NotAfter=$($cert.NotAfter.ToString('yyyy-MM-dd'))" `
                        -Cwe @('CWE-347') `
                        -Description 'Windows rejects the Authenticode signature of a DLL loaded into the live process, so the signature proves neither the publisher nor that the file is unmodified. A replaced DLL signed the same way would look no different.' `
                        -Fix 'Sign the module with a code-signing certificate that chains to a CA Windows trusts, with an RFC3161 timestamp. For a CA-issued signer, first re-check with signtool verify /pa /v on a connected host.'
                    continue
                }
                # No signer, or no revocation answer from this host: could not be checked.
                $sev = 'INFO'
            } elseif ($sysDir) {
                $sev = 'INFO'
            } else {
                $sev = 'MEDIUM'
            }
            New-TcpkFinding -Module 'runtime' -RuleId 'loaded.unsigned' `
                -Severity $sev -Confidence 'Confirmed' `
                -Title "Loaded module $($m.Name) signature=$($sig.Status)" `
                -File $file -Evidence "PID=$($p.Id) status=$($sig.Status)" `
                -Cwe @('CWE-347')
        }

        if ($unread.Count) {
            $names = ConvertTo-TcpkEvidenceText (@($unread | Select-Object -First 10) -join ', ') -Max 2000
            if ($unread.Count -gt 10) { $names = "$names (+$($unread.Count - 10) more)" }
            New-TcpkFinding -Module 'runtime' -RuleId 'loaded.signature-unread' `
                -Severity 'INFO' -Confidence 'Skipped' `
                -Title "$($p.Name): $($unread.Count) loaded module(s) whose signature was not read" `
                -File "$($p.Name) (PID $($p.Id))" `
                -Evidence "not-read=$($unread.Count); $names" `
                -Description 'Whether these modules are signed was not decided. A file on a network share, or on a drive that may be one, is never opened by this check. This is not a clean result.' `
                -Fix 'Run the scan elevated and in the session of the process. For a module on a share, check the signature on the server.'
        }
        if (Test-TcpkCheckBudgetExpired) { break proc }
    }

    $modSkipped = $modTotal - $modIdx
    if ($modSkipped -gt 0 -or $late) {
        $rest = "$modSkipped of $modTotal modules"
        if ($late) { $rest = "$rest and $late process(es)" }
        New-TcpkSkippedFinding -RuleId 'loaded.budget-exhausted' `
            -Title "Loaded-module signature check stopped early: $rest not verified" `
            -Reason ("This check hit its wall-clock budget after $modIdx modules. Authenticode " +
                "verification can block on a CRL/OCSP fetch when the network is filtered, and a " +
                "browser or Electron target loads hundreds of modules, so the usual cause is " +
                "revocation lookups timing out rather than the modules themselves. The remaining " +
                "ones are UNVERIFIED, not unsigned. Re-run with network access to the CA's " +
                "CRL endpoints, or raise -CheckBudgetSec.")
    }
}
