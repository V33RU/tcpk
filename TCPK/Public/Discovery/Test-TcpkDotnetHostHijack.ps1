function Test-TcpkDotnetHostHijack {
<#
.SYNOPSIS
    A43. What the .NET host and runtime load before any application code runs, and whether a
    standard user can supply it.

.DESCRIPTION
    Test-TcpkAppDomainHijack covers the AppDomainManager of .NET Framework. This check covers the
    other places where configuration decides what is loaded before Main:

      * runtimeconfig.json, runtimeconfig.dev.json and deps.json: which assemblies the host uses
        and which extra directories (additionalProbingPaths) it takes them from
      * CLR profiler: COR_PROFILER and CORECLR_PROFILER with their enable and path variables, and
        from .NET 11 on the same names with the prefix DOTNET_
      * DOTNET_STARTUP_HOOKS
      * DOTNET_ROOT: the directory an apphost takes hostfxr.dll from
      * the directory a single-file program unpacks its libraries to

    The target has to hold .NET code: a runtimeconfig.json or deps.json, a single-file program, or
    a PE with a CLI header. Otherwise the check says nothing.

    WHERE THE VARIABLES COME FROM

      target   the Environment value of a service that runs the target, and the .bat, .cmd and
               .ps1 scripts the target ships. A task has no environment of its own.
      host     the machine environment and the environment of the scanning user. Nothing ties them
               to the target, so they are INFO, with the services of the target they reach.

    RULE IDS

      dotnethost.runtimeconfig-writable    a standard user can change the file
      dotnethost.deps-writable
      dotnethost.probing-path-writable     deps.json lists an assembly the application directory
                                           lacks, and a standard user can supply the file the host
                                           looks for in a probing path
      dotnethost.profiler-plantable        a service loads this file, and a standard user can
      dotnethost.startup-hook-plantable    replace or create it
      dotnethost.runtime-root-plantable
      dotnethost.bundle-extract-plantable  a service or task of another account unpacks libraries
                                           into a directory where a standard user can place them
                                           first. Always a lead.
      dotnethost.launcher-sets-host-var    a shipped script sets one of the variables. INFO, or a
                                           lead when a standard user can supply the file it names
      dotnethost.probing-path-configured   INFO inventory: the setting is there and no file was
      dotnethost.runtimeconfig-dev-shipped found that a standard user can supply
      dotnethost.profiler-configured
      dotnethost.startup-hook-configured
      dotnethost.runtime-root-configured
      dotnethost.bundle-extract-base
      dotnethost.not-evaluated             INFO, Skipped: what could not be read or decided

    SEVERITY follows who runs the program. HIGH with boundary=true for a service, a privileged task
    or an elevated program when every step was measured. MEDIUM for a file that exists when nothing
    privileged runs the program (HIGH while the list of services or tasks is incomplete), LOW for a
    missing one. A profiler that is switched off, or kept out by DOTNET_EnableDiagnostics=0, is
    not reported. A file inside the audited directory that a standard user can replace is left to
    the install directory check.

    CONFIDENCE is Confirmed only when the file is fully determined, its permissions were read, and
    the step from the setting to the file was measured on a .NET host or is documented. A %VAR% in
    a service variable, a profiler DLL found through the COM registration, a profiler class that is
    no class ID in braces, a runtimeconfig.json that was not read, a relative path, an ARM64 program,
    a .NET Framework program built for version 2, a dotnet.exe that the target ships and everything a
    script sets give Inferred.

    LIMITS

      * The environment of running processes is not read, nor is the profile of a service account,
        so its temp directory and its user variables are not known.
      * A service wrapper passes its environment to a program this check does not identify. What
        its variables name is reported as a lead.
      * DOTNET_ADDITIONAL_DEPS in a script is listed, not followed. DOTNET_SHARED_STORE and the
        language resources in deps.json are not looked at. A program that rolls forward to a newer
        major version is judged by the version it was built for. Profilers attached over the
        diagnostics port and notification profilers are not covered.
      * Only the first of DOTNET_ROOT_<ARCH>, DOTNET_ROOT(x86) and DOTNET_ROOT that is set is
        judged. The apphost goes on to the next one when the directory of the first is missing.
      * Off Windows only the files of the target are read. No permission is measured there.

    Static: reads configuration, the registry and ACLs. Never starts the application, never writes.

.PARAMETER Path
    File or directory to scan.

.EXAMPLE
    Test-TcpkDotnetHostHijack -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return }
    $dir = "$($item.FullName)"
    if (-not $item.PSIsContainer) { $dir = "$($item.DirectoryName)" }

    $onWindows = Test-TcpkIsWindows
    $run = New-TcpkDotnetRun -Root $dir
    if (-not (Initialize-TcpkDotnetRun -Run $run -OnWindows $onWindows)) {
        # A program that was not read can be a .NET program.
        New-TcpkDotnetSkipFinding -Run $run
        return
    }

    $measure = $onWindows
    if (-not $onWindows) {
        Add-TcpkDotnetSkip -Run $run -Text 'permissions, services and environment variables: they are read on Windows only'
    } elseif ((Get-TcpkPathLocality -Path $dir).IsNetwork) {
        # The groups in an ACL on a server are not the groups of this host.
        $measure = $false
        Add-TcpkDotnetSkip -Run $run -Text "permissions: $dir is on the network"
    }

    if ($measure) { Get-TcpkDotnetConfigFindings -Run $run }
    Get-TcpkDotnetProbingFindings -Run $run -Measure $measure
    Get-TcpkDotnetLauncherFindings -Run $run -Measure $measure
    if ($onWindows) {
        $reach = @{}
        Get-TcpkDotnetServiceFindings -Run $run -Reach $reach
        Get-TcpkDotnetBundleFindings -Run $run
        Get-TcpkDotnetAmbientFindings -Run $run -Reach $reach
    }
    New-TcpkDotnetSkipFinding -Run $run
}
