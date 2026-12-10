#requires -Version 5.1
# Reader for ClickOnce manifests. Test-TcpkClickOnce reports.
#
# A ClickOnce manifest and the side-by-side manifest of an ordinary Windows program share the root
# element, the namespaces asm.v1 to asm.v3 and the .manifest extension. Only ClickOnce has a
# <deployment> element (deployment manifest) or an <entryPoint> element (application manifest, where
# it is required). trustInfo does not tell them apart: Visual Studio also writes
# applicationRequestMinimum into the manifest of a program that is not deployed with ClickOnce.

# Returns [pscustomobject]@{ Ok; Error; Kind; CodeBases = string[]; Signed; Unhashed = string[] }.
#   Kind       'deployment', 'application' or '' (no ClickOnce manifest)
#   CodeBases  every codebase attribute, the deployment provider first
#   Signed     the root has an XML signature. Whether it is valid is not checked.
#   Unhashed   files and installed dependencies the manifest lists without a hash
function Read-TcpkClickOnceManifest {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $res = [pscustomobject]@{ Ok = $false; Error = ''; Kind = ''; CodeBases = @(); Signed = $false; Unhashed = @() }
    $x = Read-TcpkXmlFile -Path $Path
    if (-not $x.Ok) { $res.Error = $x.Error; return $res }
    $res.Ok = $true
    $top = "/*[local-name()='assembly' and starts-with(namespace-uri(), 'urn:schemas-microsoft-com:asm.')]"
    if ($x.Doc.SelectSingleNode("$top/*[local-name()='deployment']")) { $res.Kind = 'deployment' }
    elseif ($x.Doc.SelectSingleNode("$top/*[local-name()='entryPoint']")) { $res.Kind = 'application' }
    else { return $res }

    $deps = @(foreach ($n in $x.Doc.SelectNodes("$top/*[local-name()='dependency']/*[local-name()='dependentAssembly']")) { $n })
    $from = @(foreach ($n in $x.Doc.SelectNodes("$top/*[local-name()='deployment']/*[local-name()='deploymentProvider']")) { $n }) + $deps
    $res.CodeBases = @($from | ForEach-Object { Get-TcpkXmlAttribute -Node $_ -Name 'codebase' } | Where-Object { $_ } | Select-Object -Unique)
    $res.Signed = [bool]$x.Doc.SelectSingleNode("$top/*[local-name()='Signature' and namespace-uri()='http://www.w3.org/2000/09/xmldsig#']")

    # A prerequisite (the runtime itself) has no codebase and is not delivered, so it has no hash.
    $delivered = @($deps | Where-Object { Get-TcpkXmlAttribute -Node $_ -Name 'codebase' }) +
        @(foreach ($n in $x.Doc.SelectNodes("$top/*[local-name()='file']")) { $n })
    $res.Unhashed = @(foreach ($n in $delivered) {
        if ($n.SelectSingleNode("*[local-name()='hash']")) { continue }
        $name = Get-TcpkXmlAttribute -Node $n -Name 'codebase'
        if (-not $name) { $name = Get-TcpkXmlAttribute -Node $n -Name 'name' }
        $name
    })
    return $res
}
