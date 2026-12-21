function Test-TcpkWv2HostObjects {
<#
.SYNOPSIS
    G01. AddHostObjectToScript -- .NET object exposure to JS.

.DESCRIPTION
    Detects code that exposes a .NET host object to embedded JS via the
    WebView2 host-object bridge. ANY exposure is a serious attack surface
    because attacker-controlled JS can call into the exposed object's full
    public API.

    Also flags PostSharedBufferToScript, which hands a block of native process
    memory to script in the control. Script can read it, and with ReadWrite
    access write it, so if the control loads attacker-influenced content the
    buffer is an information-leak and (read-write) memory-corruption primitive.

.PARAMETER Path
    File or directory.

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        if (Test-TcpkIsFrameworkFile $pe.Name) { continue }
        $text = Read-TcpkAllText -Path $pe.FullName
        if (-not $text) { continue }

        # AddHostObjectToScriptWithOrigins contains AddHostObjectToScript as a substring, so the
        # origin-scoped variant is matched first and reported on its own. It is the sharper risk:
        # the origins list, not the top-frame boundary, is what gates access, and "*" opens it to
        # every origin (including a cross-origin iframe).
        if ($text.Contains('AddHostObjectToScriptWithOrigins')) {
            New-TcpkFinding -Module 'webview2' -RuleId 'webview2.host-object-origins' `
                -Severity 'HIGH' -Confidence 'Confirmed' `
                -Title 'WebView2 AddHostObjectToScriptWithOrigins usage' `
                -File $pe.FullName -Evidence 'AddHostObjectToScriptWithOrigins' `
                -Cwe @('CWE-749','CWE-1188','CWE-942') `
                -Description ('Exposes a .NET host object to script via the origin-scoped bridge ' +
                    '(AddHostObjectToScriptWithOrigins). Unlike the plain AddHostObjectToScript, which ' +
                    'reaches the top document, this variant extends the host object to iframes whose ' +
                    'origin matches the supplied list, so the origins array is the whole security ' +
                    'boundary. An origins list of "*" lets every origin -- including a cross-origin or ' +
                    'attacker-influenced iframe -- call the host object''s full public API. The list is ' +
                    'chosen at the call site, which this static string match does not bind: confirm it ' +
                    'is a pinned allow-list of trusted origins, not "*".') `
                -Fix 'Pass a specific allow-list of trusted origins, never "*". Scope each host object to the single frame and origin that needs it, reduce the exposed object to the minimum methods required, and prefer the WebMessageReceived bridge for one-way data.'
        }
        elseif ($text.Contains('AddHostObjectToScript')) {
            New-TcpkFinding -Module 'webview2' -RuleId 'webview2.add-host-object' `
                -Severity 'HIGH' -Confidence 'Confirmed' `
                -Title 'WebView2 AddHostObjectToScript usage' `
                -File $pe.FullName -Evidence 'AddHostObjectToScript' `
                -Cwe @('CWE-749','CWE-1188') `
                -Description 'Exposes a .NET object to embedded JS. If the WebView2 ever loads attacker-influenced content (compromised CDN, mixed-origin frame, untrusted file://), JS can call the host object''s full public API.' `
                -Fix 'Audit the exposed object surface and reduce to the minimum methods needed. Prefer the narrower WebMessageReceived bridge for one-way data passing.'
        }
        if ($text.Contains('PostSharedBufferToScript')) {
            $rw = $text.Contains('CoreWebView2SharedBufferAccess') -and $text.Contains('ReadWrite')
            $ev = 'PostSharedBufferToScript'
            if ($rw) { $ev += '; CoreWebView2SharedBufferAccess.ReadWrite referenced' }
            New-TcpkFinding -Module 'webview2' -RuleId 'webview2.post-shared-buffer' `
                -Severity 'MEDIUM' -Confidence 'Confirmed' `
                -Title 'WebView2 PostSharedBufferToScript usage' `
                -File $pe.FullName -Evidence $ev `
                -Cwe @('CWE-200','CWE-1188') `
                -Description ('The app hands a shared memory buffer to script in the WebView2 control via ' +
                    'PostSharedBufferToScript (CoreWebView2 shares it with all content in the control; ' +
                    'CoreWebView2Frame shares it with one frame). Script reads that native process memory ' +
                    'directly, and with ReadWrite access can write it, so if the control ever loads ' +
                    'attacker-influenced content the buffer is an information-leak primitive and, shared ' +
                    'read-write, a memory-corruption primitive into the host process. The access mode and ' +
                    'the target origin set the severity and are chosen at the call site, which this static ' +
                    'string match does not bind; ' + $(if ($rw) { 'the binary references ReadWrite shared-buffer access.' } else { 'no ReadWrite shared-buffer access string was seen in this binary.' })) `
                -Fix ('Share buffers read-only (CoreWebView2SharedBufferAccess.ReadOnly) unless the page ' +
                    'must write, scope the share to a single trusted frame (CoreWebView2Frame) with a ' +
                    'pinned origin, and size the buffer to the data shared. Prefer the WebMessageReceived ' +
                    'bridge for one-way data when a shared buffer is not required.')
        }
        if ($text -match 'AreHostObjectsAllowed\s*=\s*true') {
            New-TcpkFinding -Module 'webview2' -RuleId 'webview2.are-host-objects-allowed' `
                -Description 'WebView2 has AreHostObjectsAllowed set to true, so web content in the control can call the native host objects the app exposed. If any navigable content is remote or attacker-influenced, that web-to-native bridge is a code-execution path into the host process.' `
                -Severity 'HIGH' -Confidence 'Confirmed' `
                -Title 'WebView2 AreHostObjectsAllowed=true' `
                -File $pe.FullName -Evidence $matches[0] `
                -Cwe @('CWE-749')
        }
    }
}
