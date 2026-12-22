# How each tab works

A block diagram per Classic GUI tab: what you give it, the engine cmdlet it runs, and what comes
back. The Hybrid GUI exposes the same engines under its Workspace / Analysis / Tools nav. For the
tab-to-group map see [gui-tabs-flow.md](gui-tabs-flow.md); for the whole pipeline see the
[README](../README.md#how-it-works).

## Dashboard

```mermaid
flowchart LR
    I[Loaded run<br/>findings json] --> E[Rank by severity<br/>and confidence] --> O[Findings table<br/>+ evidence pane]
```

## Audit

```mermaid
flowchart LR
    I[Target<br/>file · folder · app · process] --> E[Invoke-TcpkAudit<br/>buckets A-J] --> O[Report files<br/>+ findings]
```

## Recon

```mermaid
flowchart LR
    I[Target] --> E[Get-TcpkAppIdentity] --> O[Profile<br/>native · .NET · Electron · WebView2]
```

## Exploits

```mermaid
flowchart LR
    I[Finding or target] --> G[Enable-TcpkExploit<br/>session gate] --> E[Prober cmdlets<br/>-ConfirmActive] --> O[Observed effect<br/>+ evidence]
```

## SBOM

```mermaid
flowchart LR
    I[Audit output] --> E[Export-TcpkSbom<br/>+ CVE lookup] --> O[Component list<br/>+ advisories]
```

## Hardening

```mermaid
flowchart LR
    I[PE / target] --> E[Get-TcpkPeHardening] --> O[Hardening matrix<br/>ASLR · DEP · CFG · XFG ...]
```

## Signing

```mermaid
flowchart LR
    I[PE / target] --> E[Get-TcpkSigningMatrix<br/>Test-TcpkSignature] --> O[Signature status<br/>+ fault detail]
```

## Logs

```mermaid
flowchart LR
    I[Run output folder] --> E[Get-TcpkGuiActionDir] --> O[Past runs<br/>+ evidence files]
```

## Intercept

```mermaid
flowchart LR
    I[Target request] --> E[Invoke-TcpkIntercept] --> O[Captured requests]
```

## Pcap

```mermaid
flowchart LR
    I[pcap file] --> T[Get-TcpkTshark] --> E[Invoke-TcpkPcapReview] --> O[Findings · conversations<br/>TLS · BT / Zigbee · graph]
```

## Creds

```mermaid
flowchart LR
    I[Target / process] --> E[Get-TcpkStoredCredentials<br/>Test-TcpkMemorySecrets<br/>Test-TcpkClipboardSecrets<br/>Test-TcpkCredentialLiveness] --> O[Secret findings]
```

## Runtime

```mermaid
flowchart LR
    I[Live process] --> E[Test-Tcpk* battery<br/>DACLs · pipes · modules<br/>tokens · memory · RPC] --> O[Runtime findings]
```

## Asar

```mermaid
flowchart LR
    I[Electron app.asar] --> E[Get-TcpkAsarNpmAudit<br/>Get-TcpkBlockEntropy] --> O[Archive tree<br/>+ npm audit]
```

## Hex

```mermaid
flowchart LR
    I[File + offset] --> E[Read-TcpkRangeBytes<br/>Get-TcpkByteMapSamples<br/>Get-TcpkFileStructure] --> O[Hex view<br/>+ structure]
```

## Decompiler

```mermaid
flowchart LR
    I[Assembly / method] --> E[Invoke-TcpkDecompile<br/>Get-TcpkCallsiteSinkMap] --> O[C# / IL<br/>+ search + AI analysis]
```

## ProcMon

```mermaid
flowchart LR
    I[Running target] --> E[Test-TcpkDllSearchTrace<br/>ETW] --> G[Get-TcpkAttackGraph] --> O[Trace events<br/>+ graph]
```

## Graph

```mermaid
flowchart LR
    I[Findings / PE] --> E[Get-TcpkAttackGraph<br/>Get-TcpkPeInfo] --> O[Attack-path<br/>+ relational graph]
```

## Dependencies

```mermaid
flowchart LR
    I[Target] --> E[Get-TcpkDependencyTree] --> O[Dependency tree]
```

## Live Edit

```mermaid
flowchart LR
    I[Target process<br/>Frida tcpk_hook.js] --> E[Start-TcpkInterceptPipe<br/>named pipe tcpk_intercept] --> X[Edit buffer] --> O[Forward modified IPC]
```

## Agent

```mermaid
flowchart LR
    I[Analyst message] --> E[Invoke-TcpkAgentConverse<br/>read now · action gated] --> O[Reply + observations]
```

Full agent path: [redteam-agent-flow.md](redteam-agent-flow.md).

## Toolbox

```mermaid
flowchart LR
    I[Text / file] --> E[Invoke-TcpkJwtCrack<br/>Get-TcpkToolHashes<br/>Convert-TcpkToolText<br/>Get-TcpkToolCertReport] --> O[Offline result]
```
