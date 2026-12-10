function Test-TcpkManagedNativeLoad {
<#
.SYNOPSIS
    Native libraries that managed code loads by a call: LoadLibrary, NativeLibrary.Load and the
    preloader of System.Data.SQLite.

.DESCRIPTION
    Test-TcpkPInvokeSurface reads P/Invoke declarations. A library that the code loads itself is in no
    declaration. This check reads the calls from IL and judges the names that are literals.

    Calls: LoadLibrary and LoadLibraryEx (through P/Invoke), NativeLibrary.Load and TryLoad, and
    AssemblyLoadContext.LoadUnmanagedDllFromPath. LoadLibraryEx with a data or resource flag, or with the
    flag that takes signed files only, gives nothing. The arguments are followed on the IL stack to a
    literal; a name that is worked out at run time is counted and not judged.

      pinvoke.dynamic-load-bare-name      a bare name. It is searched for from the directory of the program,
                                          not of the assembly (NativeLibrary.Load with an assembly:
                                          like a P/Invoke). Scored like pinvoke.bare-name
      pinvoke.dynamic-load-path-writable  a literal path where a standard user decides what is there.
                                          HIGH for a privileged process, or when the list of services
                                          and tasks was incomplete; MEDIUM for a file that exists and LOW
                                          for a missing one when no privileged process was found
      pinvoke.sqlite-preload-plantable    System.Data.SQLite looks for SQLite.Interop.dll in folders of its
                                          own. Reported when a folder it looks into first can be created
                                          in a directory that takes no files, or when
                                          PreLoadSQLite_BaseDirectory leads to a place outside the target
                                          that a standard user controls. Always a lead
      pinvoke.native-load-surface         INFO, per assembly: the calls, and the hooks that decide names in
                                          code (SetDllImportResolver, ResolvingUnmanagedDll, an overridden
                                          LoadUnmanagedDll)
      pinvoke.not-evaluated               INFO: what could not be read

    LIMITS. A wrapper around these functions in another assembly is not followed. A path on a share is
    named and never opened. For a relative path only the directory of the program is judged. Off Windows
    the permissions are not read, so bare names are leads and paths give nothing.
    Nothing is loaded and no file is written.

.PARAMETER Path
    File or directory.

.PARAMETER BundleSource
    The directory of the single-file .NET programs that -Path was unpacked from, one folder per program.

.EXAMPLE
    Test-TcpkManagedNativeLoad -Path 'C:\Program Files\Acme'

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [string]$BundleSource = '')

    Clear-TcpkDllResolveCache
    $map = $null
    $relevant = $false
    $providers = New-Object 'System.Collections.Generic.List[string]'
    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        $sqlite = ($pe.Name -ieq 'System.Data.SQLite.dll' -and -not $BundleSource)
        $skip = [bool](Test-TcpkIsFrameworkFile $pe.Name)
        if ($skip -and -not $sqlite) { continue }
        $hd = Read-TcpkClrHeader -Path $pe.FullName
        if (-not $hd.Managed -and -not $hd.Error) { continue }
        if ($null -eq $map) { $map = New-TcpkManagedTarget -Path $Path -BundleSource $BundleSource }
        if (Test-TcpkCheckBudgetExpired) {
            $relevant = $true
            Add-TcpkDotnetSkip -Run $map.Run -Text "time ran out before $($pe.Name) and the files after it were read"
            break
        }
        if (-not $hd.Managed) {
            $relevant = $true
            Add-TcpkDotnetSkip -Run $map.Run -Text "$($pe.Name) could not be read ($($hd.Error))"
            continue
        }
        if ($sqlite) { $providers.Add($pe.FullName) }
        if ($skip) { continue }
        $read = Read-TcpkNativeLoadCalls -Path $pe.FullName
        if (-not $read.Ok) { $relevant = $true; Add-TcpkDotnetSkip -Run $map.Run -Text "the code of $($pe.Name) was not read to the end ($($read.Error))" }
        if (-not $read.Calls.Count -and -not $read.Hooks.Count -and -not $read.Dynamic) { continue }
        $relevant = $true
        New-TcpkNativeLoadSurfaceFinding -File $pe.FullName -Read $read
        if (-not $read.Calls.Count) { continue }
        $unit = Get-TcpkManagedUnit -Map $map -File $pe.FullName
        if ($null -eq $unit) { continue }
        Get-TcpkNativeLoadFindings -Map $map -Unit $unit -File $pe.FullName -Read $read
    }
    if ($null -eq $map) { return }
    if ($providers.Count) { $relevant = $true; Get-TcpkSqlitePreloadFindings -Map $map -Providers $providers.ToArray() }
    if ($relevant) { New-TcpkManagedSkipFinding -Map $map -What 'native library load calls' -Dimension 'native-load-not-evaluated' }
}
