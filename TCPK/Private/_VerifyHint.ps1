# Per-finding manual re-validation playbook.
#
# Get-TcpkVerifyHint returns a clear, multi-line, COPY-PASTE-SAFE block per finding:
#   # WHAT THIS CHECKS: <plain-English purpose>
#   # STEP 1 - RUN THIS IN POWERSHELL:   (or: DO THIS MANUALLY)
#   <the actual command>                 <- the only non-comment line(s); paste-and-run
#   # STEP 2 - READ THE OUTPUT:
#   #   VULNERABLE  if  <what a bad result looks like>
#   #   OK          if  <what a good result looks like>
#   # NOTE: <extra guidance>              (optional)
#   # TOOL: <which tool>
#
# Every line except the command itself is a '#' comment, so pasting the whole
# block into PowerShell runs the command and ignores the explanations.
# File and Evidence come from the audited target, so they only ever reach a command
# through ConvertTo-TcpkHintLiteral, and comment fields are kept to one line.
# Used by both the HTML and Excel reports.

# A file name, manifest alias, URL host or pipe name from the target becomes one
# single-quoted literal. Control characters go, since CR or LF would end the line (or a
# '#' comment line) and let the rest run. Every character PowerShell reads as a single
# quote is doubled: ' and also the curly and low-9 quotes U+2018 to U+201B.
function ConvertTo-TcpkHintLiteral {
    [CmdletBinding()]
    param(
        [string]$Value,
        [string]$Placeholder = ''
    )
    $v = [regex]::Replace("$Value", '[\p{Cc}\u2028\u2029]', ' ')
    if (-not $v.Trim()) { $v = $Placeholder }
    return "'" + [regex]::Replace($v, '[''\u2018-\u201B]', '$0$0') + "'"
}

function Format-TcpkVerifyHint {
    [CmdletBinding()]
    param(
        [string]$What,                 # plain-English: what this verifies / what the command does
        [string]$Run,                  # paste-and-run PowerShell one-liner (omit for manual-only checks)
        [string[]]$Manual = @(),       # manual steps, one per line (used when there is no one-liner)
        [string]$Vulnerable,           # what a BAD (vulnerable) result looks like
        [string]$Ok,                   # what a GOOD (safe) result looks like
        [string]$Info,                 # for informational checks: a single "what it means" line (instead of Vulnerable/Ok)
        [string]$Note,                 # optional extra guidance
        [string]$Tool                  # which tool(s) to use
    )
    $nl = "`r`n"
    # Comment fields can carry finding text (a RuleId, a path). A line break in one would
    # end the '#' comment and the rest would run when the block is pasted.
    $one = { param($s) [regex]::Replace("$s", '[\p{Cc}\u2028\u2029]', ' ') }
    $What = & $one $What; $Vulnerable = & $one $Vulnerable; $Ok = & $one $Ok
    $Info = & $one $Info; $Note = & $one $Note; $Tool = & $one $Tool
    $Manual = @($Manual | ForEach-Object { & $one $_ })
    $L = New-Object System.Collections.Generic.List[string]
    if ($What) { $L.Add("# WHAT THIS CHECKS: $What") }
    if ($Run) {
        $L.Add("# STEP 1 - RUN THIS IN POWERSHELL:")
        $L.Add($Run)
    } elseif ($Manual.Count) {
        $L.Add("# STEP 1 - DO THIS MANUALLY:")
        foreach ($m in $Manual) { $L.Add("#   - $m") }
    }
    if ($Info) {
        $L.Add("# STEP 2 - WHAT IT MEANS:")
        $L.Add("#   $Info")
    } else {
        $L.Add("# STEP 2 - READ THE OUTPUT:")
        if ($Vulnerable) { $L.Add("#   VULNERABLE  if  $Vulnerable") }
        if ($Ok)         { $L.Add("#   OK          if  $Ok") }
    }
    if ($Note) { $L.Add("# NOTE: $Note") }
    if ($Tool) { $L.Add("# TOOL: $Tool") }
    return ($L -join $nl)
}

function Get-TcpkVerifyHint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RuleId,
        [string]$File,
        [string]$Evidence
    )

    # $File may be a .NET type/method name from IL analysis (e.g. 'App.DownloaderClient/<>c'),
    # not a filesystem path. Split-Path would read the '/' as a PSProvider and throw, so only
    # split a real Windows path (contains a backslash) and guard it.
    $dir = if ($File -and $File -match '\\') { try { Split-Path -Parent $File } catch { '<install-dir>' } } else { '<install-dir>' }
    $hostName = if ($Evidence -match 'https?://([^/\s|]+)') { $matches[1] } else { '<host>' }
    # These all come from the target. Commands below only use the quoted forms.
    $fq    = ConvertTo-TcpkHintLiteral -Value $File -Placeholder '<file>'
    $dirq  = ConvertTo-TcpkHintLiteral -Value $dir -Placeholder '<install-dir>'
    $hostq = ConvertTo-TcpkHintLiteral -Value $hostName -Placeholder '<host>'

    $h = switch -Regex ($RuleId) {

        '^pe\.missing-mitigations' {
            Format-TcpkVerifyHint `
                -What "Re-checks the binary's exploit mitigations (ASLR, DEP, CFG, HighEntropyVA)." `
                -Run "Get-TcpkPeHardening -Path $fq" `
                -Vulnerable "the table shows ASLR=NO or DEP=NO (a core memory-corruption defense is missing)." `
                -Ok "ASLR, DEP, CFG and HighEntropyVA all show YES." `
                -Tool "PowerShell (alternative: dumpbin /headers)"
        }
        '^pe-imports\.|^dllsearch\.(phantom-dll|delayload-phantom)' {
            # Both the normal-import and delay-import phantom rules (dllsearch.phantom-dll /
            # dllsearch.delayload-phantom) land here so the same dumpbin step re-validates a
            # phantom import whichever check found it. dumpbin /imports lists both the normal
            # and the delay-load import sections.
            Format-TcpkVerifyHint `
                -What "Lists the DLLs this binary imports (normal and delay-load), to spot any that could be planted from a writable folder." `
                -Run "dumpbin /imports $fq" `
                -Vulnerable "a listed DLL can resolve from a user-writable directory (DLL planting / search-order hijack)." `
                -Ok "every imported DLL binds from System32 or the application directory." `
                -Tool "Visual Studio 'dumpbin' (Developer Command Prompt)"
        }
        '^pe-exports\.' {
            Format-TcpkVerifyHint `
                -What "Lists the functions this binary exposes to other callers." `
                -Run "dumpbin /exports $fq" `
                -Vulnerable "a sensitive or privileged function is callable with no authentication." `
                -Ok "the exports are inert or internal-only." `
                -Tool "Visual Studio 'dumpbin'"
        }
        '^authenticode|^codeintegrity' {
            Format-TcpkVerifyHint `
                -What "Checks the file's Authenticode digital signature." `
                -Run "Get-AuthenticodeSignature -LiteralPath $fq | Format-List Status,StatusMessage,SignerCertificate" `
                -Vulnerable "Status is NotSigned, HashMismatch, or Unknown (the file is unsigned, tampered, or untrusted)." `
                -Ok "Status is Valid." `
                -Tool "PowerShell"
        }
        '^strongname' {
            Format-TcpkVerifyHint `
                -What "Checks whether a .NET assembly is strong-named (which makes it harder to silently replace)." `
                -Run "[Reflection.AssemblyName]::GetAssemblyName($fq).GetPublicKeyToken()" `
                -Vulnerable "the output is EMPTY - the assembly is not strong-named and can be modified or swapped out." `
                -Ok "a public-key token (a row of bytes) is printed." `
                -Tool "PowerShell"
        }
        '^secrets\.|app-config\.connstring|app-config\.machine-key' {
            Format-TcpkVerifyHint `
                -What "Scans the file's text for things that look like LIVE secrets - Azure storage keys, connection strings, PEM private keys, AWS access keys, or JWT tokens." `
                -Run "([regex]::Matches([Text.Encoding]::Unicode.GetString([IO.File]::ReadAllBytes($fq)),'DefaultEndpointsProtocol=https?;[A-Za-z0-9=;._/+\-]{0,300}AccountKey=[A-Za-z0-9+/=]{20,}|AccountKey=[A-Za-z0-9+/=]{20,}|-----BEGIN [A-Z ]+KEY|AKIA[A-Z0-9]{16}|eyJ[A-Za-z0-9_-]{10,}')).Value" `
                -Vulnerable "it prints a real secret - e.g. AccountKey=..., a DefaultEndpointsProtocol=... connection string, an AKIA... AWS key, an eyJ... JWT, or a -----BEGIN ... KEY----- block." `
                -Ok "it prints nothing (only placeholders, or there are no secrets in the file)." `
                -Note "this reads the file as UTF-16 (Unicode) text. If the secret is stored as plain ASCII, change ::Unicode to ::UTF8 and run it again. To dump EVERY readable string instead: strings.exe -u $fq" `
                -Tool "PowerShell built-in (alternative: Sysinternals strings.exe)"
        }
        '^session\.' {
            Format-TcpkVerifyHint `
                -What "Re-checks how the app handles session cookies/tokens (HttpOnly/Secure/SameSite flags, token in URL, weak token generation, expiry) in the flagged file." `
                -Run "Select-String -LiteralPath $fq -Pattern 'HttpOnly|Secure|SameSite|cookieless|Guid\.NewGuid|new Random|sessionid=|access_token=|isPersistent|timeout' -AllMatches | Select-Object LineNumber,Line" `
                -Vulnerable "a session cookie is set without HttpOnly/Secure, a token is carried in the URL, the session id is generated from Guid.NewGuid()/Random, or the session never expires." `
                -Ok "session cookies set HttpOnly+Secure+SameSite, tokens travel in headers/secure cookies, and tokens come from a CSPRNG with a sane expiry." `
                -Note "for compiled .NET, open the flagged method in a decompiler (ILSpy/dnSpy) to confirm the setting governs a real session; for the running app, inspect the actual Set-Cookie headers/tokens with Burp or Fiddler." `
                -Tool "PowerShell + a .NET decompiler / intercepting proxy (Burp / Fiddler)"
        }
        '^tls-bypass\.cert-callback-accepts-all' {
            Format-TcpkVerifyHint `
                -What "TCPK proved from IL that a certificate-validation callback returns true unconditionally (or uses the BCL accept-all validator) - the client accepts ANY server certificate." `
                -Run "Test-TcpkTlsBypass -Path $dirq" `
                -Vulnerable "the flagged method's body is 'ldc.i4.1; ret' (return true) with no chain build, thumbprint compare, or SslPolicyErrors check." `
                -Ok "the method validates the chain / compares a thumbprint / checks errors == SslPolicyErrors.None before returning." `
                -Note "this is already CONFIRMED. Open the flagged Type::Method in ILSpy/dnSpy to capture the PoC. The callback may live in a SIBLING assembly, so scan the whole install dir (-Path the folder, not one DLL)." `
                -Tool "PowerShell (TCPK IL prover) + ILSpy/dnSpy for the screenshot"
        }
        '^tls-bypass\.' {
            Format-TcpkVerifyHint `
                -What "A TLS validation override was referenced. Confirm whether it actually disables certificate/hostname checking." `
                -Run "Test-TcpkTlsBypass -Path $dirq" `
                -Vulnerable "a cert/hostname callback returns true unconditionally, or validation mode is None." `
                -Ok "the callback builds a chain / compares a thumbprint / validates the hostname." `
                -Note "run against the whole install dir, not just one DLL - the callback often lives in a sibling assembly. TCPK auto-confirms accept-all callbacks (rule tls-bypass.cert-callback-accepts-all) via the Mono.Cecil IL prover." `
                -Tool "PowerShell + a .NET decompiler (ILSpy / dnSpy)"
        }
        # ONE branch used to cover callsites.*, deser.*, xxe.* and webview2.*, which is 51
        # rules, with a VULNERABLE/OK pair written for the TLS case. So a SQL injection
        # finding told the analyst "VULNERABLE if the flagged method returns a constant
        # 'true' for certificate validation". Split by family below.
        #
        # MOST OF THESE USE -Info, NOT -Vulnerable/-Ok, AND THAT IS DELIBERATE.
        # A VULNERABLE/OK pair is a promise that the two halves are mutually exclusive,
        # exhaustive, and decidable by reading the decompiled method. Correct pairs were
        # drafted for all 51 rules and every one failed review: they asked the reader to
        # judge whether a value was "external" (a taint judgement the IL does not show),
        # left the most common code shape matching neither half, or named .NET APIs and
        # overloads that do not behave as claimed. A hint that states a test it cannot back
        # is the same defect as a finding that states evidence it did not observe, so these
        # say what was matched and what to go and read, and stop there. Replace an -Info
        # with a real pair only for a rule where both halves are visible in the IL.

        '^callsites\.disabled-cert-validation' {
            # The one rule the old shared text was actually written for, so it keeps a real
            # VULNERABLE/OK pair: both halves are a single IL shape you can see directly.
            Format-TcpkVerifyHint `
                -What "Finds the certificate-validation callback TCPK flagged so you can read what it returns." `
                -Run "Test-TcpkCallsites -Path $fq | Confirm-TcpkTlsBypass" `
                -Vulnerable "the callback returns a constant true on every path, which in IL is 'ldc.i4.1; ret' with no branch." `
                -Ok "the callback builds an X509Chain, compares a thumbprint, or checks SslPolicyErrors before returning." `
                -Note "pipe the finding through Confirm-TcpkTlsBypass to have TCPK prove it: that cmdlet lists callsites.disabled-cert-validation among the rules it re-checks, and its Mono.Cecil IL prover reads the method body rather than the string table. It takes a finding on the pipeline or a single -Dll, not -Path." `
                -Tool "PowerShell + a .NET decompiler (ILSpy / dnSpy)"
        }
        '^deser\.idunno-anticsrf-' {
            # Re-run on the application root (the folder above bin\), so the application's own and
            # sub-folder web.config files are read again. The run is rooted at the application, so a
            # parent web.config or applicationHost.config is not read; the Note says so.
            $idRoot = if ($dir -ne '<install-dir>' -and $dir -match '[\\/]bin$') { $dir -replace '[\\/]bin$', '' } else { $dir }
            Format-TcpkVerifyHint `
                -What "Re-checks the Idunno.AntiCsrf DLL (published hash and IL sink) and the registrations in its application's own and sub-folder web.config files (CVE-2026-131914)." `
                -Run "Test-TcpkDeserialization -Path $(ConvertTo-TcpkHintLiteral -Value $idRoot -Placeholder '<install-dir>') | Where-Object RuleId -like 'deser.idunno-anticsrf-*' | Format-List Severity,Confidence,File,Evidence" `
                -Vulnerable "deser.idunno-anticsrf-module is CRITICAL with Confidence Confirmed or Confirmed (IL): the vulnerable module is registered by the application's own web.config." `
                -Ok "no finding, or only deser.idunno-anticsrf-dll at INFO Likely-FP (IL): a build that is not one of the published hashes and whose IL has no Deserialize call or ldftn on a state formatter TCPK recognises. Its Fix still asks you to read PreRequestHandlerExecute." `
                -Note "HIGH Inferred means one piece is not proven: the sink in this copy (IL not read, or receiver / argument / reachability not traced; Evidence says which), or the registration for its application (none found, only ones whose type names another assembly, only inherited, from applicationHost.config, below the application level, httpModules-only with Integrated validation off, or an app pool read from applicationHost.config whose pipeline does not load the registered section). When File is the DLL, this run does not see a parent web.config or applicationHost.config: if Evidence says 'inherited from' or names applicationHost.config, a deser.idunno-anticsrf-dll 'no registration found' result from this run does not clear the lead, and when the Evidence 'app pool:' line names applicationHost.config, a CRITICAL result from this run (which reads no app pool) does not overrule it. Re-run on the original scan root, or read that entry in the parent web.config or %windir%\System32\inetsrv\config\applicationHost.config by hand. The hash, the IL and the config entry are the proof; no payload is needed." `
                -Tool "PowerShell"
        }
        '^deser\.' {
            Format-TcpkVerifyHint `
                -What "Locates the deserialization call sites so you can see which TYPE the payload is allowed to instantiate." `
                -Run "Test-TcpkDeserialization -Path $dirq | Confirm-TcpkDeserialization" `
                -Info "a deserializer is only a vulnerability when the payload can choose the type to construct. Read the flagged method and establish two things: where the serialized bytes come from, and whether a SerializationBinder, a type allow-list or a fixed generic type constrains what may be built. Confirm-TcpkDeserialization reads the IL and reports Confirmed (IL) or Likely-FP (IL), so check its verdict before spending time in a decompiler." `
                -Note "Evidence on these findings is the matched API or config string, not a method name, so use the decompiler's analyzer on that API to reach the call sites." `
                -Tool "PowerShell + a .NET decompiler (ILSpy / dnSpy)"
        }
        '^xxe\.' {
            Format-TcpkVerifyHint `
                -What "Locates the XML parsing configured to process DTDs or external entities." `
                -Run "Test-TcpkXxe -Path $dirq" `
                -Info "the question is whether the parser resolves anything outside the document, and whether the XML it parses can come from outside the application. Read the flagged method for how DtdProcessing and XmlResolver are set on the XmlReaderSettings, and follow the parsed stream back to its source." `
                -Note "a DTD in an XML file that ships inside the application is not by itself a finding; it matters when the same parser configuration is reused for input the application receives at runtime." `
                -Tool "PowerShell + a .NET decompiler (ILSpy / dnSpy)"
        }
        '^webview2\.' {
            Format-TcpkVerifyHint `
                -What "Locates the WebView2 host-bridge configuration so you can see what web content can reach native code." `
                -Run "Test-TcpkWv2HostObjects -Path $dirq" `
                -Info "the question is which origins the control can navigate to, and what a page reached that way can call. Read the flagged method for the navigation and message handling, and for every host object or message handler work out what the page can invoke through it." `
                -Note "check the navigation guard as well as the bridge: a bridge reachable only from a page the application ships is a much smaller surface than the same bridge reachable from an arbitrary URL." `
                -Tool "PowerShell + a .NET decompiler (ILSpy / dnSpy)"
        }
        '^callsites\.' {
            Format-TcpkVerifyHint `
                -What "Finds the exact code locations TCPK flagged so you can read the real logic in a decompiler." `
                -Run "Test-TcpkCallsites -Path $fq | Confirm-TcpkCallsiteUsage" `
                -Info "this rule matched an API reference, which is not a finding on its own. Read the flagged method and work out how the dangerous argument is built: a compile-time constant is not a bug, a value assembled at runtime from data the application receives is. Confirm-TcpkCallsiteUsage reads the IL and reports Confirmed (IL) when it can trace a runtime-assembled value into the call, or Likely-FP (IL) when it finds a guard, and it names the guard it found." `
                -Note "Evidence on these findings is the matched pattern text (for example 'SqlCommand'), not a method name, so use the decompiler's analyzer on that API to reach the call sites." `
                -Tool "PowerShell + a .NET decompiler (ILSpy / dnSpy)"
        }
        '^csv\.' {
            Format-TcpkVerifyHint `
                -What "Checks whether data the app exports to CSV/Excel could be interpreted as a spreadsheet FORMULA (CSV/formula injection)." `
                -Manual @(
                    "In the app, put a value that STARTS WITH = into a field that later gets exported -- e.g. type   =1+1   (or   =HYPERLINK('http://attacker/x','click')  ) into a name/comment/description field.",
                    "Use the app's normal Export-to-CSV / Export-to-Excel feature to export that data.",
                    "Open the exported .csv / .xlsx in Microsoft Excel and look at the cell you controlled."
                ) `
                -Vulnerable "Excel shows '2' (the formula ran) or a clickable hyperlink -- the leading '=' was NOT escaped, so =WEBSERVICE(...)/=HYPERLINK(...) can exfiltrate data and (older Excel) =cmd|... can run commands." `
                -Ok "Excel shows the literal text   =1+1   (the cell was prefixed with a single quote or the formula characters were neutralized)." `
                -Note "Also try leading   +   -   @   tab and carriage-return; all are treated as formula starters by spreadsheet apps." `
                -Tool "the app + Microsoft Excel"
        }
        '^(backend\.endpoint|endpoints\.|scheme\.)' {
            Format-TcpkVerifyHint `
                -What "Confirms whether a backend host the app talks to is reachable, and how the connection is secured." `
                -Run "Test-NetConnection $hostq -Port 443" `
                -Vulnerable "the host is contacted over http:// (credentials sent in cleartext) or it accepts a forged/invalid certificate." `
                -Ok "it uses https with a valid, properly-validated certificate." `
                -Note "to see the real traffic, capture it with Burp or Fiddler while using the app." `
                -Tool "PowerShell + an intercepting proxy (Burp / Fiddler)"
        }
        '^update\.' {
            Format-TcpkVerifyHint `
                -What "Inspects the app's update/download flow for missing integrity checks." `
                -Run "Test-TcpkUpdateFlow -Path $dirq" `
                -Vulnerable "it applies a downloaded update with NO signature or hash check (remote code execution via a poisoned update server)." `
                -Ok "it verifies a signature or hash before extracting or running the payload." `
                -Note "decompile the update method to confirm the check actually runs." `
                -Tool "PowerShell + a .NET decompiler"
        }
        '^tls\.' {
            Format-TcpkVerifyHint `
                -What "Tests whether the app pins or validates its TLS server certificates." `
                -Run "Test-TcpkTlsPinning -Path $dirq" `
                -Vulnerable "the app's HTTPS calls SUCCEED when routed through your forged-certificate proxy (no pinning / no validation)." `
                -Ok "those calls FAIL through the proxy (pinning or validation is working)." `
                -Note "to test live, MITM the running app with mitmproxy or Burp using a self-signed CA." `
                -Tool "PowerShell + mitmproxy / Burp"
        }
        '^ports\.' {
            Format-TcpkVerifyHint `
                -What "Shows which network ports the running process is listening on." `
                -Run "Get-NetTCPConnection -State Listen -OwningProcess (Get-Process '<process>').Id" `
                -Vulnerable "LocalAddress is 0.0.0.0 or :: (listening on all interfaces) and the service needs no authentication." `
                -Ok "it binds 127.0.0.1 only, or the listener requires authentication." `
                -Note "replace <process> with the app's process name; the app must be running." `
                -Tool "PowerShell"
        }
        '^(pipe\.|pipe-dacl)' {
            # the pipe name is the finding Evidence -- fill it in so the command is runnable as-is
            $pname = if ($Evidence) { $Evidence } else { '<name>' }
            $pq = ConvertTo-TcpkHintLiteral -Value $pname -Placeholder '<name>'
            $pathq = ConvertTo-TcpkHintLiteral -Value ('\\pipe\\' + $pname)
            Format-TcpkVerifyHint `
                -What "Checks named-pipe IPC endpoints and who is allowed to connect to them." `
                -Run "[System.IO.Directory]::GetFiles('\\\\.\\pipe\\') | Select-String $pq" `
                -Vulnerable "Everyone or Users have write access to the pipe (any local user can inject IPC messages)." `
                -Ok "the pipe is restricted to its owner or SYSTEM." `
                -Note "after finding the pipe, check its permissions: accesschk -accepteula $pathq" `
                -Tool "PowerShell + Sysinternals accesschk"
        }
        '^(com\.|msix\.com-server)' {
            # com.InprocServer32 and its peers write the registry value first, then '; hive='. Only the value can be searched for.
            $clsq = ConvertTo-TcpkHintLiteral -Value ("$Evidence" -replace '; hive=HK(LM|CU); view=.*$', '') -Placeholder '<clsid>'
            Format-TcpkVerifyHint `
                -What "Looks for a COM CLSID that a standard user could hijack." `
                -Run "reg query `"HKCR\\CLSID`" /s /f $clsq" `
                -Vulnerable "a standard user can register the same CLSID under HKCU and hijack activation of the COM server." `
                -Ok "the CLSID lives only under HKLM and the HKCU path is not user-writable." `
                -Tool "reg.exe"
        }
        '^registry\.weak-dacl' {
            Format-TcpkVerifyHint `
                -What "Checks whether a standard user can write to a machine-wide registry key." `
                -Run "(Get-Acl -LiteralPath $fq).Access | Where-Object { `$_.IdentityReference -match 'Users|Everyone' -and `$_.RegistryRights -match 'Write|FullControl' }" `
                -Vulnerable "it returns one or more rows (a normal user can modify this machine-wide key)." `
                -Ok "it returns nothing." `
                -Tool "PowerShell"
        }
        '^registry\.footprint' {
            Format-TcpkVerifyHint `
                -What "Shows the values stored under a registry key the app uses." `
                -Run "Get-ItemProperty -LiteralPath $fq" `
                -Vulnerable "a value holds a secret, or a trust decision that a user could read or change." `
                -Ok "only benign configuration is present." `
                -Tool "PowerShell"
        }
        '^(acl\.|install-dir\.)' {
            Format-TcpkVerifyHint `
                -What "Shows the file/folder permissions so you can see who is allowed to modify it." `
                -Run "(Get-Acl -LiteralPath $fq).Access | Format-Table IdentityReference,FileSystemRights,AccessControlType" `
                -Vulnerable "Users or Everyone have Write / Modify / FullControl (they can replace the file)." `
                -Ok "only SYSTEM and Administrators can write." `
                -Note "for a quick one-line view: icacls $fq" `
                -Tool "PowerShell (alternative: icacls)"
        }
        '^scheduled-task\.' {
            Format-TcpkVerifyHint `
                -What "Checks whether a privileged scheduled task runs a file that a normal user can overwrite." `
                -Run "schtasks /query /tn `"<taskname>`" /xml" `
                -Vulnerable "a SYSTEM or HighestAvailable task's executable (or its folder) is user-writable (replace it and it runs elevated)." `
                -Ok "only SYSTEM/Admins can write both the task and its target binary." `
                -Note "then check the target binary's permissions: (Get-Acl '<path-to-task-exe>').Access" `
                -Tool "schtasks + PowerShell"
        }
        '^driver\.' {
            Format-TcpkVerifyHint `
                -What "Checks a kernel driver/service for weak signing or an exposed IOCTL surface (bring-your-own-vulnerable-driver risk)." `
                -Run "Get-AuthenticodeSignature -LiteralPath $fq | Format-List Status" `
                -Vulnerable "it is unsigned/weakly-signed, or its IOCTLs lack access checks." `
                -Ok "it is WHQL-signed with a locked-down IOCTL surface." `
                -Note "also inspect the service configuration: sc.exe qc <serviceName>" `
                -Tool "PowerShell + sc.exe"
        }
        '^uac\.' {
            Format-TcpkVerifyHint `
                -What "Reads the executable's UAC manifest (the privilege level it asks Windows for)." `
                -Run "Test-TcpkUacManifest -Path $fq" `
                -Vulnerable "autoElevate=true or level=requireAdministrator (any bug in the app becomes elevation-of-privilege)." `
                -Ok "level = asInvoker (runs with the caller's privileges)." `
                -Tool "PowerShell"
        }
        '^wmi\.' {
            Format-TcpkVerifyHint `
                -What "Looks for permanent WMI event subscriptions, a common stealth persistence technique." `
                -Run "Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer; Get-CimInstance -Namespace root/subscription -ClassName __EventFilter" `
                -Vulnerable "an EventConsumer runs code on a trigger and is undocumented." `
                -Ok "there are none, or only a documented product subscription." `
                -Tool "PowerShell"
        }
        '^dpapi\.' {
            Format-TcpkVerifyHint `
                -What "Tests whether a DPAPI-protected blob can be decrypted in the current user's context (i.e. recovered with no master password). Run on a TEST machine only." `
                -Run "[Reflection.Assembly]::LoadWithPartialName('System.Security'); [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($fq),`$null,'CurrentUser')" `
                -Vulnerable "it DECRYPTS and returns bytes - the secret is recoverable in the user context." `
                -Ok "it throws an error, or the blob uses machine scope plus extra entropy." `
                -Note "only run this against data you are authorized to test, on a non-production machine." `
                -Tool "PowerShell"
        }
        '^deps\.nuget-deprecated' {
            # Id and version come from the Evidence ('nuget.org: <id> <version> deprecated'), which
            # comes from the target. Only values that pass the NuGet id and normalized version
            # rules reach the command or the page link; anything else leaves a placeholder.
            $nid = '<id>'; $nver = '<version>'
            $em = [regex]::Match("$Evidence", '^nuget\.org: (\S+) (\S+) deprecated')
            if ($em.Success) {
                if ($em.Groups[1].Value -cmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\z') { $nid = $em.Groups[1].Value }
                if ($em.Groups[2].Value -cmatch '^\d+\.\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\z') { $nver = $em.Groups[2].Value.ToLowerInvariant() }
            }
            $page = "https://www.nuget.org/packages/$nid/$nver"
            $means = "'reasons' listed: nuget.org still marks this version deprecated (Legacy: no longer maintained; CriticalBugs: bugs that make it unsuitable; Other: see 'message'), and 'alternatePackage' names the package the owner recommends instead. 'not deprecated': the version is not deprecated (any more)."
            if ($nver -match '^[^-]+-.*\.') {
                # A dotted prerelease label is SemVer 2.0.0 only, and the plain (not gzip) hive
                # below holds SemVer 1.0 versions only.
                Format-TcpkVerifyHint `
                    -What "Shows the deprecation nuget.org records for this package version." `
                    -Manual @("Open $page in a web browser.", 'A deprecated version shows a banner with the reason and the alternative package.') `
                    -Info "A banner on the page: nuget.org still marks this version deprecated, and the banner names the reason (Legacy, CriticalBugs or Other) and any alternative package. No banner: the version is not deprecated (any more)." `
                    -Tool "a web browser"
                break
            }
            # registration5-semver1 answers plain JSON (measured 2026-12-11; the registration5-gz-*
            # hives always answer gzip), which Invoke-RestMethod reads on Windows PowerShell 5.1 and 7.
            $regq = ConvertTo-TcpkHintLiteral -Value "https://api.nuget.org/v3/registration5-semver1/$($nid.ToLowerInvariant())/$nver.json"
            Format-TcpkVerifyHint `
                -What "Reads the deprecation nuget.org records for this package version: the registration entry, then the catalog entry it points to." `
                -Run ('if ([int][Net.ServicePointManager]::SecurityProtocol -ne 0) { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 }; ' +
                      '$leaf = Invoke-RestMethod -Uri ' + $regq + '; $dep = (Invoke-RestMethod -Uri $leaf.catalogEntry).deprecation; ' +
                      'if ($dep) { $dep | ConvertTo-Json -Depth 4 } else { ''not deprecated'' }') `
                -Info $means `
                -Note "an HTTP 404 means this version is not in the SemVer 1.0 hive. Manual alternative: open $page in a web browser; a deprecated version shows a banner with the reason and the alternative package." `
                -Tool "PowerShell (Windows PowerShell 5.1 or 7), or a web browser"
        }
        '^deps\.nuget-outdated' {
            # Id and version come from the Evidence ('nuget.org: <id> <version> shipped; ...'),
            # which comes from the target. Only an id that passes the NuGet id rule reaches the
            # command, and only a release version reaches the text; anything else is a placeholder.
            $nid = '<id>'; $nver = '<version>'
            $em = [regex]::Match("$Evidence", '^nuget\.org: (\S+) (\S+) shipped;')
            if ($em.Success) {
                if ($em.Groups[1].Value -cmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\z') { $nid = $em.Groups[1].Value }
                if ($em.Groups[2].Value -cmatch '^\d+\.\d+\.\d+(?:\.\d+)?\z') { $nver = $em.Groups[2].Value }
            }
            # The flat-container index answers plain JSON (measured 2026-12-11), which
            # Invoke-RestMethod reads on Windows PowerShell 5.1 and 7. [version] sorts the release
            # versions as numbers; a release version has 3 or 4 numeric parts.
            $idxq = ConvertTo-TcpkHintLiteral -Value "https://api.nuget.org/v3-flatcontainer/$($nid.ToLowerInvariant())/index.json"
            Format-TcpkVerifyHint `
                -What "Lists the release versions nuget.org has for $nid (its version index), to compare with the shipped $nver." `
                -Run ('if ([int][Net.ServicePointManager]::SecurityProtocol -ne 0) { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 }; ' +
                      '$v = @((Invoke-RestMethod -Uri ' + $idxq + ').versions | Where-Object { $_ -notlike ''*-*'' } | Sort-Object { [version]$_ }); ' +
                      '''latest stable: '' + $v[-1]; ''newest of each major: '' + (@($v | Group-Object { ([version]$_).Major } | ForEach-Object { $_.Group[-1] }) -join '', '')') `
                -Info "'latest stable' is the highest release version nuget.org has for the package, and 'newest of each major' the highest of each major version. The finding still holds when they are as far ahead of the shipped version as the finding says. The index does not mark unlisted versions, so one of them can be unlisted. Newer releases are not a CVE result." `
                -Note "an HTTP 404 means nuget.org has no package of that id. Manual alternative: open https://www.nuget.org/packages/$nid in a web browser; its version list shows the listed versions." `
                -Tool "PowerShell (Windows PowerShell 5.1 or 7), or a web browser"
        }
        '^cve\.' {
            if ($Evidence -match 'framework-dependent \.NET runtime') {
                # runtimeconfig.json names the lowest runtime the app accepts; the machine's newest
                # installed patch of that line is what runs, so the file's version decides nothing.
                Format-TcpkVerifyHint `
                    -What "Lists the .NET runtimes installed on a machine that runs the app. The app does not ship its runtime: it runs on the newest installed patch of the release line its runtimeconfig.json names ($fq)." `
                    -Run "dotnet --list-runtimes" `
                    -Vulnerable "the newest runtime of that release line (Microsoft.NETCore.App, or the AspNetCore / WindowsDesktop one the finding names) is below the fixed version in the finding." `
                    -Ok "it is at or above the fixed version." `
                    -Note "the finding groups every OSV advisory for that release line; each one applies only while the installed runtime is below its own fixed version." `
                    -Tool "PowerShell"
                break
            }
            if ($Evidence -match 'Node\.js version string read from the runtime executable') {
                # Node.js inside an Electron/Chromium exe: the exe's FileVersion is the app's or the
                # runtime's, never Node's, so comparing it with the Node.js fix gives a wrong verdict.
                Format-TcpkVerifyHint `
                    -What "Prints the Electron and Node.js version strings inside the runtime executable. The Node.js version came from such a string, not from a Node binary, so the finding is a lead." `
                    -Run "Select-String -LiteralPath $fq -Pattern 'Electron/[0-9]+\.[0-9]+\.[0-9]+','node\.js/v?[0-9]+\.[0-9]+\.[0-9]+' -AllMatches | ForEach-Object { `$_.Matches.Value } | Sort-Object -Unique" `
                    -Vulnerable "the Node.js version is below the fixed version in the advisory AND the release notes of the printed Electron (or runtime) version do not list the CVE as fixed or backported." `
                    -Ok "the Node.js version is at or above the fixed version, or the runtime's release notes list the CVE as fixed or backported." `
                    -Note "the runtime can backport Node.js fixes without changing the version string, so its release notes decide it. Fix by upgrading the runtime, not Node.js." `
                    -Tool "PowerShell"
                break
            }
            Format-TcpkVerifyHint `
                -What "Reads the shipped file's version so you can compare it against the CVE's fixed version." `
                -Run "(Get-Item -LiteralPath $fq).VersionInfo.FileVersion" `
                -Vulnerable "the printed version is BELOW the fixed version listed in the advisory." `
                -Ok "the printed version is greater than or equal to the fixed version." `
                -Note "cross-check the full match list: Get-TcpkCveMatches -Path $dirq" `
                -Tool "PowerShell"
        }
        '^(log\.|pii\.|telemetry|etw\.)' {
            Format-TcpkVerifyHint `
                -What "Inspects the app's log and telemetry files for sensitive data." `
                -Run "Test-TcpkLogFiles -Path $dirq; Test-TcpkPiiInLogs -Path $dirq" `
                -Vulnerable "the logs or telemetry payloads contain secrets, tokens, or personal data (PII)." `
                -Ok "they are sanitized / contain no sensitive values." `
                -Note "open the reported log and telemetry files and read the payloads yourself to confirm." `
                -Tool "PowerShell"
        }
        '^named-object\.' {
            Format-TcpkVerifyHint `
                -What "Checks named kernel objects (events, mutexes, sections) for predictable names that another process could squat." `
                -Manual @('Open Sysinternals WinObj as administrator.', 'Browse to \BaseNamedObjects and find the named object.') `
                -Vulnerable "a Global\ object has a predictable name and a default DACL (squattable for denial-of-service or a race condition)." `
                -Ok "the name is randomized, or the DACL is restrictive." `
                -Tool "Sysinternals WinObj"
        }
        '^(antidebug\.|integrity\.|timing\.|antiinjection)' {
            Format-TcpkVerifyHint `
                -What "These are anti-tamper / hardening signals, not vulnerabilities by themselves." `
                -Manual @('Decompile the flagged routine in a .NET or native decompiler.', 'Check whether the anti-debug / integrity check actually gates execution.') `
                -Info "Informational. It is GOOD if the check genuinely stops execution when triggered; it is WEAK (but still not a vuln) if the check is present but never enforced." `
                -Tool "a .NET / native decompiler"
        }
        '^(wer\.|pagefile\.|mem\.)' {
            Format-TcpkVerifyHint `
                -What "Checks crash-dump and pagefile settings that could leak secrets to disk." `
                -Run "reg query `"HKLM\\SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting`"" `
                -Vulnerable "full crash dumps are enabled, or the pagefile is not cleared at shutdown (in-memory secrets can reach disk)." `
                -Ok "crash dumps are minidump-only AND ClearPageFileAtShutdown = 1." `
                -Tool "reg.exe / PowerShell"
        }
        '^window\.exists' {
            Format-TcpkVerifyHint `
                -What "Checks whether the app exposes a top-level window that accepts inter-process window messages." `
                -Manual @('Run the app.', 'Inspect its windows with Spy++ or WinSpy.') `
                -Vulnerable "a window handles WM_COPYDATA or custom messages without validating the sender or the payload." `
                -Ok "messages are validated, or those messages are not handled." `
                -Tool "Spy++ / WinSpy"
        }
        '^wcf\.' {
            Format-TcpkVerifyHint `
                -What "Checks the app's WCF / ServiceModel bindings for weak transport security." `
                -Manual @("Open the app's .config file and find the <system.serviceModel> bindings.") `
                -Vulnerable "it uses basicHttpBinding (clear-text) or security mode = None." `
                -Ok "it uses a TLS transport binding with a real authentication mode." `
                -Tool "any text editor"
        }
        '^entropy\.' {
            Format-TcpkVerifyHint `
                -What "Surfaces long high-entropy strings in the file that might be embedded secrets." `
                -Run "Select-String -LiteralPath $fq -Pattern '[A-Za-z0-9+/_-]{24,}' -AllMatches | ForEach-Object { `$_.Matches.Value }" `
                -Vulnerable "a printed high-entropy string turns out to be a live key or secret." `
                -Ok "the strings are hashes, cache-busters, or asset IDs." `
                -Tool "PowerShell"
        }
        '^crypto\.' {
            Format-TcpkVerifyHint `
                -What "Checks how the app uses cryptography - looking for hardcoded keys or weak modes." `
                -Manual @('Decompile the crypto routine that references this file/value.') `
                -Vulnerable "a hardcoded key/IV is used, or PaddingMode.None / PasswordDeriveBytes appears." `
                -Ok "keys are derived per-user (PBKDF2 / Argon2) with a random salt, using AES-GCM." `
                -Tool "a .NET decompiler"
        }
        '^jwt\.' {
            $tokq = ConvertTo-TcpkHintLiteral -Value $Evidence -Placeholder '<token>'
            Format-TcpkVerifyHint `
                -What "Decodes the payload of the flagged JWT so you can read its claims." `
                -Run "`$p=($tokq -split '\.'); [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String((`$p[1]+'===').Substring(0,(`$p[1].Length+3) -band -4).Replace('-','+').Replace('_','/')))" `
                -Vulnerable "alg = none, or the token is unexpired / carries sensitive claims." `
                -Ok "it is an expired sample token with no secrets." `
                -Note "you can also paste the token into an OFFLINE jwt decoder (never a live online one)." `
                -Tool "PowerShell (alternative: an offline jwt decoder)"
        }
        '^keymaterial\.' {
            Format-TcpkVerifyHint `
                -What "Tests whether a shipped key/cert file contains a usable PRIVATE key." `
                -Run "Get-PfxData -FilePath $fq -ErrorAction SilentlyContinue; Get-Content -LiteralPath $fq -TotalCount 2" `
                -Vulnerable "a private key loads with no password / an empty password (enables server impersonation or code signing)." `
                -Ok "it is encrypted with a password that is not shipped, or only public certificates are present." `
                -Tool "PowerShell"
        }
        '^truststore\.' {
            Format-TcpkVerifyHint `
                -What "Checks whether the app installed its own root CA into the Windows trust store." `
                -Run "Get-ChildItem Cert:\LocalMachine\Root, Cert:\CurrentUser\Root | Where-Object { `$_.Subject -match '<vendor>' }" `
                -Vulnerable "a custom ROOT CA is present (it can MITM TLS, or sign code trusted machine-wide)." `
                -Ok "no app-owned root CA is installed." `
                -Note "replace <vendor> with the app's publisher name." `
                -Tool "PowerShell (alternative: certlm.msc)"
        }
        '^aiserver\.(bind-all-interfaces|local-server)$' {
            # Static lead: File is a shipped file, not an endpoint. Take the port from the
            # Evidence when it names one, so the command runs as written. Address text the
            # Evidence itself marks as not rated is not used.
            $aiEv = "$Evidence" -replace 'all-interfaces address text seen but not rated: [^|;]*', ''
            $aiPort = '<port>'
            $aiNote = "run the app first. Replace <port> with the port the bundled server listens on (Get-NetTCPConnection -State Listen shows it)."
            $aiFound = ''
            if ($aiEv -match '(?:0\.0\.0\.0|127\.0\.0\.1|localhost|\[::1?\]):([0-9]{2,5})(?![0-9])') { $aiFound = $matches[1] }
            elseif ($aiEv -match '(?:port=|--port |\.listen\()([0-9]{2,5})(?![0-9])') { $aiFound = $matches[1] }
            if ($aiFound) {
                $aiPort = $aiFound
                $aiNote = "run the app first. Port $aiPort is the one named in the Evidence; the running server may be configured to use another."
            } elseif ($aiEv -match 'OLLAMA_HOST=') {
                $aiPort = '11434'
                $aiNote = "run the app first. The host variable in the Evidence carries no port; 11434 is that engine's default."
            }
            if ($RuleId -match 'bind-all-interfaces') {
                $aiNote += " To see whether the listener answers from the network, repeat with this machine's LAN address in place of 127.0.0.1."
            }
            $aiNote += " aiserver.port-open-unidentified means the port is open but did not answer as a model API: no result either way."
            Format-TcpkVerifyHint `
                -What "The finding is a static reading of shipped files. This probes the running inference server with read-only GET requests and no credential, and reports what it answered." `
                -Run "Enable-TcpkExploit -Acknowledge; Confirm-TcpkAiInferenceServer -Endpoint '127.0.0.1:$aiPort'" `
                -Vulnerable "aiserver.unauth-reachable is returned: the model API answered a request that carried no credential." `
                -Ok "nothing is returned (no listener on that port), or aiserver.reachable-authed is returned (the API asked for a credential)." `
                -Note $aiNote `
                -Tool "TCPK (gated active probe)"
        }
        '^aiserver\.(engine-library|local-llm-client)$' {
            Format-TcpkVerifyHint `
                -What "Re-reads the shipped files for inference-engine libraries and loopback inference endpoints." `
                -Run "Test-TcpkAiInferenceServer -Path $dirq" `
                -Info "inventory only. aiserver.engine-library lists in-process tensor / model-runtime libraries, which open no socket. aiserver.local-llm-client means a shipped file holds the address of an inference server that is not part of the target. Neither is a weakness of the target." `
                -Tool "PowerShell"
        }
        '^aiserver\.(unauth-reachable|origin-unchecked|ollama-probllama-version|reachable-authed|port-open-unidentified)$' {
            # A live finding carries host:port in File; a static lead carries a binary path.
            $aiEndpoint = '127.0.0.1:<port>'
            $aiPathNote = "Add -Path '<install-dir>' to check the listener against the target: when the image of the process that owns the port is found outside that folder, the records are reported as INFO and not as target findings."
            $aiNote = "run the app first; replace <port> with the port the bundled server listens on. $aiPathNote"
            if ($File -and [regex]::IsMatch($File, '\A(\[[0-9A-Za-z:.%]+\]|[A-Za-z0-9_.\-]+):[0-9]{1,5}\z')) {
                $aiEndpoint = $File
                $aiNote = "the server must be running. $aiPathNote"
            }
            Format-TcpkVerifyHint `
                -What "Sends read-only GET requests (/api/tags and /v1/models, then / and /api/version once a model list came back) to the inference server with no credential, and reports what it answered." `
                -Run "Enable-TcpkExploit -Acknowledge; Confirm-TcpkAiInferenceServer -Endpoint $(ConvertTo-TcpkHintLiteral -Value $aiEndpoint)" `
                -Vulnerable "aiserver.unauth-reachable is returned: a JSON model list came back with no credential and no probed route asked for one. It is MEDIUM or HIGH on a server identified as Ollama, and LOW on a product that was not identified, where only the model list is shown to be readable and the inference routes are left for a manual check. aiserver.origin-unchecked means the list also came back for a foreign Host header, or for a foreign Origin together with a permissive Access-Control-Allow-Origin." `
                -Ok "aiserver.reachable-authed (a probed route answered 401, or 403 with WWW-Authenticate) or aiserver.port-open-unidentified (no model list came back) is returned, or nothing is returned because the port is closed." `
                -Note $aiNote `
                -Tool "TCPK (gated active probe)"
        }
        '^selfhost\.' {
            Format-TcpkVerifyHint `
                -What "Checks whether the app runs its own local HTTP/socket server, and whether that server needs authentication." `
                -Run "Get-NetTCPConnection -State Listen -OwningProcess (Get-Process '<process>').Id" `
                -Vulnerable "it binds 0.0.0.0 / all interfaces and serves data without auth (e.g. curl http://localhost:<port>/ returns content)." `
                -Ok "it binds 127.0.0.1 and requires authentication." `
                -Note "run the app first; replace <process> with its process name." `
                -Tool "PowerShell + curl"
        }
        '^zipslip\.' {
            Format-TcpkVerifyHint `
                -What "Checks an archive-extraction routine for path-traversal (the 'Zip Slip' bug)." `
                -Manual @('Decompile the extraction loop.') `
                -Vulnerable "it writes Path.Combine(dest, entry.FullName) without checking the resolved path stays under dest (test with an entry named ..\..\evil)." `
                -Ok "it canonicalizes the path and verifies it StartsWith(dest) before writing." `
                -Tool "a .NET decompiler"
        }
        '^debugflags\.' {
            Format-TcpkVerifyHint `
                -What "Checks whether a debug / feature flag can be toggled to disable a security control." `
                -Run "Select-String -LiteralPath $fq -Pattern $(ConvertTo-TcpkHintLiteral -Value $Evidence -Placeholder '<flag>')" `
                -Vulnerable "the flag is reachable via config / environment / argument and disables a control (test by setting it and observing)." `
                -Ok "it is dead code or compile-time only." `
                -Tool "PowerShell + a decompiler"
        }
        '^firewall\.' {
            Format-TcpkVerifyHint `
                -What "Lists the inbound firewall allow-rules the app created." `
                -Run "Get-NetFirewallRule -Direction Inbound -Action Allow | Where-Object DisplayName -match '<vendor>' | Get-NetFirewallPortFilter" `
                -Vulnerable "an inbound allow rule exposes an unauthenticated listener (especially 'Any' remote address or the Public profile)." `
                -Ok "the rules are scoped/removed, or the listener authenticates." `
                -Note "replace <vendor> with the app's name." `
                -Tool "PowerShell"
        }
        '^avexclusion\.' {
            Format-TcpkVerifyHint `
                -What "Checks for Microsoft Defender exclusions that cover the app (malware placed there would run unscanned)." `
                -Run "Get-MpPreference | Select-Object ExclusionPath,ExclusionProcess,ExclusionExtension" `
                -Vulnerable "the app's own path, process, or extension is excluded from scanning." `
                -Ok "no app-owned exclusion exists." `
                -Note "run PowerShell elevated (as administrator) to read these settings." `
                -Tool "PowerShell (elevated)"
        }
        '^(servicebin|taskbin)\.' {
            Format-TcpkVerifyHint `
                -What "Checks whether a service/task binary (or its folder) can be replaced by a normal user." `
                -Run "(Get-Acl -LiteralPath $fq).Access | Format-Table IdentityReference,FileSystemRights,AccessControlType" `
                -Vulnerable "Users or Everyone can Write/Modify the binary or its folder (replace it and it runs as the service account)." `
                -Ok "only administrators can write." `
                -Note "for a quick one-line view: icacls $fq" `
                -Tool "PowerShell (alternative: icacls)"
        }
        '^process\.dacl' {
            Format-TcpkVerifyHint `
                -What "Checks the running process's security descriptor for weak access rights." `
                -Manual @('Run the app.', 'In Process Hacker: right-click the process -> Properties -> Security -> Permissions.') `
                -Vulnerable "Users or Everyone have Write / CreateThread / AllAccess (you could inject code into an elevated process)." `
                -Ok "the process keeps a default, restrictive DACL." `
                -Note "command-line alternative: accesschk -p -accepteula <process>" `
                -Tool "Process Hacker / Sysinternals accesschk"
        }
        '^(memsecret\.|env\.secret)' {
            Format-TcpkVerifyHint `
                -What "Searches the running process's heap and environment block for live secrets." `
                -Run "Test-TcpkMemorySecrets -ProcessName '<process>'; Test-TcpkProcessEnvSecrets -ProcessName '<process>'" `
                -Vulnerable "a live secret / token / password is recoverable from the heap or the environment." `
                -Ok "nothing is found (secrets are protected in memory and cleared after use)." `
                -Note "the app must be running; replace <process> with its process name." `
                -Tool "TCPK (alternative: Process Hacker memory search)"
        }
        '^attacksurface\.' {
            Format-TcpkVerifyHint `
                -What "A map of the entry points TCPK found - protocols, pipes, COM, RPC, ports, listeners." `
                -Manual @('Open attack-surface.json in the output folder.', 'Triage each entry point for authentication and input validation.') `
                -Info "Informational map, not a vulnerability by itself. Use it to decide what to test next." `
                -Tool "TCPK"
        }
        '^chain\.' {
            Format-TcpkVerifyHint `
                -What "This is a CORRELATED finding - TCPK combined several lower-severity findings into one exploit chain. Confirm each link, then prove the end-to-end path." `
                -Manual @(
                    'Re-read the "Contributing conditions" in this finding''s Description.',
                    'Open each contributing finding (listed in this finding''s Evidence) and confirm it on its own.',
                    'Then prove the chain end-to-end on a TEST machine (e.g. plant the payload / craft the link, trigger the update or activation, observe code execution or privilege gain).'
                ) `
                -Vulnerable "every link confirms AND the end-to-end path runs attacker-controlled code or elevates privilege." `
                -Ok "any single link is a false positive or not actually reachable - that breaks the chain." `
                -Tool "TCPK (the contributing checks) + manual end-to-end validation"
        }
        '^protocol\.sink-reachable' {
            Format-TcpkVerifyHint `
                -What "Checks whether URI/file activation input in this binary can flow into a dangerous sink (process launch, deserialization, or path/file write)." `
                -Run "Test-TcpkCallsites -Path $fq" `
                -Vulnerable "decompiling the activation handler shows the URI / file argument reaching Process.Start / ShellExecute / a deserializer / a built file path with no validation." `
                -Ok "the argument is validated or allow-listed before any sink, or the sink uses a constant value (not the activation input)." `
                -Note "open the activation handler (OnActivated / ProtocolActivatedEventArgs) in ILSpy or dnSpy and trace the Uri/file value to each sink listed in the Evidence." `
                -Tool "PowerShell + a .NET decompiler (ILSpy / dnSpy)"
        }
        '^msix\.alias-shadowing' {
            # the alias name is the finding Evidence -- fill it in so the command runs as-is
            $aq = ConvertTo-TcpkHintLiteral -Value $Evidence -Placeholder '<alias>'
            Format-TcpkVerifyHint `
                -What "Checks whether an appExecutionAlias registers a name that shadows a common command on PATH." `
                -Run "where.exe $aq; Get-Command $aq -All -ErrorAction SilentlyContinue | Select-Object Source" `
                -Vulnerable "the WindowsApps alias resolves BEFORE the real tool (where.exe lists the %LOCALAPPDATA%\Microsoft\WindowsApps stub first), so typing the command runs the app, not the tool." `
                -Ok "no collision, or the real tool resolves first / the alias name is unique to this app." `
                -Note "alias stubs live in %LOCALAPPDATA%\Microsoft\WindowsApps (a per-user, user-writable PATH dir)." `
                -Tool "PowerShell (where.exe / Get-Command)"
        }
        '^mcp\.' {
            Format-TcpkVerifyHint `
                -What "Re-reads the MCP host config and lists every server entry with the rules that fired on it." `
                -Run "Test-TcpkMcpHostConfig -Path $fq | Format-List Severity,RuleId,Title,Evidence" `
                -Vulnerable "the entry named in the Title is still in the file and the Evidence matches what the file says (secrets are masked in the output; compare by location, not by value)." `
                -Ok "the entry is gone, or was changed to a fixed program, a pinned package, a reference instead of a literal credential, or an https / wss endpoint. Disabling an entry clears its launch and endpoint findings, not a credential stored in it." `
                -Note "this is a static read of the file. Open it next to the output to confirm which host loads it." `
                -Tool "TCPK / PowerShell"
        }
        default {
            Format-TcpkVerifyHint `
                -What "Re-validate this finding using its reported File and Evidence values." `
                -Manual @("Re-run the TCPK check for rule '$RuleId'.", "Inspect the reported File and Evidence; use the Evidence value as a search term.") `
                -Vulnerable "the Evidence value is real, reachable, and does what the finding describes." `
                -Ok "the Evidence is a false positive (a placeholder, dead code, or unreachable)." `
                -Tool "TCPK / PowerShell"
        }
    }
    return [string](@($h) | Select-Object -First 1)
}
