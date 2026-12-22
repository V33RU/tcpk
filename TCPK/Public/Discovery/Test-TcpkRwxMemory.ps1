function Test-TcpkRwxMemory {
<#
.SYNOPSIS
    Executable + writable (RWX) virtual-memory allocation / re-protection (IL).

.DESCRIPTION
    A region allocated or re-protected as PAGE_EXECUTE_READWRITE (0x40) or
    PAGE_EXECUTE_WRITECOPY (0x80) is both writable and executable at once. That defeats
    W^X / DEP for the region: any later write primitive (overflow, deserialization gadget,
    arbitrary write) lands directly in memory the CPU will execute, so a data-only
    corruption becomes code execution without a separate protection-change step.

    Distinct from the runtime memory-region scan (Test-TcpkMemoryRegions, which observes a
    live process): this is static and reads the first-party managed binaries with Mono.Cecil.
    It does not flag on the API name -- a plain VirtualAlloc is normal. It reads the ACTUAL
    flProtect constant fed to the call and only reports a proven RWX value:
      * VirtualAlloc / VirtualAllocEx  -- flProtect is the last argument.
      * VirtualProtect / VirtualProtectEx -- flNewProtect is the argument before lpflOldProtect.
    A protection value computed at runtime, or a safe RW / RX value, is never reported.

.PARAMETER Path
    File or directory (recursive).

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        if (Test-TcpkIsFrameworkFile $pe.Name) { continue }
        foreach ($v in (Get-TcpkRwxMemoryVerdicts -DllPath $pe.FullName)) {
            $ev = New-Object 'System.Collections.Generic.List[string]'
            $ev.Add($v.Reason)
            $ev.Add('')
            $ev.Add('LOCATION (open THIS assembly in ILSpy/dnSpy):')
            $ev.Add("  Assembly : $($v.Assembly)")
            $ev.Add("  Namespace: $($v.Namespace)")
            $ev.Add("  Type     : $($v.Type)")
            $ev.Add("  Method   : $($v.Method)")
            $ev.Add("  MD token : $($v.Token)")
            $ev.Add('')
            $ev.Add('IL PROOF (the protection constant fed to the call):')
            $ev.Add($v.Il)
            New-TcpkFinding -Module 'static' -RuleId 'memory.rwx-allocation' `
                -Severity 'MEDIUM' -Confidence $v.Confidence `
                -Title "RWX memory ($($v.Protection)) via $($v.Api): $($v.Type)::$($v.Method) in $($pe.Name)" `
                -File $pe.FullName -Evidence ($ev -join "`n") `
                -Cwe @('CWE-693') `
                -AttributionBasis 'established-code' -Subject $pe.FullName `
                -Description 'The app allocates or re-protects memory as writable AND executable (the exact constant is in the Evidence). W^X/DEP no longer covers that region, so a later memory-write bug can place and run code there directly. This is expected only for a few specific cases (a custom JIT, a trampoline/hotpatch). Confirm the region genuinely needs both permissions.' `
                -Fix 'Split write and execute: allocate the region RW (PAGE_READWRITE), write into it, then VirtualProtect it to RX (PAGE_EXECUTE_READ) before executing, and never hold PAGE_EXECUTE_READWRITE. If a JIT needs fast patching, use dual-mapping instead of a persistent RWX region.'
        }
    }
}
