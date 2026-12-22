function Test-TcpkDataSetGadget {
<#
.SYNOPSIS
    Serializable type carrying a DataSet / DataTable field (deserialization gadget, IL).

.DESCRIPTION
    A System.Data.DataSet or DataTable reconstructs arbitrary .NET types from the type
    information embedded in its serialized XML schema. A serialization-exposed type that
    declares a DataSet/DataTable member is therefore a deserialization RCE gadget on its own,
    EVEN WITHOUT Json.NET TypeNameHandling, a custom SerializationBinder, or an attacker-chosen
    type name. This is the CA2352 / CA2354 / CA2362 class.

    Distinct from Test-TcpkDeserialization, which keys on the serializer / formatter / binder
    call. This keys on the DATA MODEL: it reads type metadata with Mono.Cecil and reports a type
    that is exposed to a serializer ([Serializable], ISerializable, [DataContract],
    [XmlRoot]/[XmlType]) and declares a field or property of exactly System.Data.DataSet or
    System.Data.DataTable. The exact-type match keeps false positives low.

    The gadget fires when such a type is deserialized from attacker-controlled bytes (any
    BinaryFormatter / NetDataContractSerializer / SoapFormatter / DataContractSerializer path).
    The member value coming from trusted code at runtime does not make the type safe to
    deserialize, so confirm whether the type reaches an untrusted deserialize.

.PARAMETER Path
    File or directory (recursive).

.OUTPUTS
    [TcpkFinding]
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    foreach ($pe in Get-TcpkPeFiles -Path $Path) {
        if (Test-TcpkIsFrameworkFile $pe.Name) { continue }
        foreach ($v in (Get-TcpkSerializableDataSetVerdicts -DllPath $pe.FullName)) {
            $ev = New-Object 'System.Collections.Generic.List[string]'
            $ev.Add("A serialization-exposed type ($($v.Exposure)) declares a DataSet/DataTable member, the CA2352 gadget shape.")
            $ev.Add('')
            $ev.Add('LOCATION (open THIS assembly in ILSpy/dnSpy):')
            $ev.Add("  Assembly : $($v.Assembly)")
            $ev.Add("  Namespace: $($v.Namespace)")
            $ev.Add("  Type     : $($v.Type)")
            $ev.Add("  MD token : $($v.Token)")
            $ev.Add("  Exposure : $($v.Exposure)")
            $ev.Add("  Member(s): $($v.Members)")
            New-TcpkFinding -Module 'static' -RuleId 'deser.dataset-gadget' `
                -Severity 'MEDIUM' -Confidence $v.Confidence `
                -Title "Serializable type holds a DataSet/DataTable (deser gadget): $($v.Type) in $($pe.Name)" `
                -File $pe.FullName -Evidence ($ev -join "`n") `
                -Cwe @('CWE-502') `
                -AttributionBasis 'established-code' -Subject $pe.FullName `
                -Description 'The type is exposed to a serializer and declares a System.Data.DataSet or DataTable member (shown in the Evidence). A DataSet rebuilds arbitrary types from its serialized schema, so deserializing this type from attacker-controlled bytes is remote code execution without needing TypeNameHandling or a chosen type name. Confirm whether the type is deserialized from any untrusted source (BinaryFormatter, NetDataContractSerializer, SoapFormatter, or a DataContractSerializer given this as a known type).' `
                -Fix 'Do not expose DataSet/DataTable in a serializable contract. Replace it with a plain typed DTO, or if a DataSet must be carried, read it with DataSet.ReadXml under a strict schema (SetTypedDataSetSchema) and never from BinaryFormatter / NetDataContractSerializer. Treat the containing type as untrusted-input-only.'
        }
    }
}
