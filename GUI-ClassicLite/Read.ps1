# Runs on a private PowerShell worker. Only read the selected section.
param($directory, $section, $files, $colors)
$ErrorActionPreference = 'Stop'
if (!$directory) {
    $demo = @(
        @('HIGH','Release manifest needs review','Packaging','Confirm the release manifest matches the approved build.'),
        @('MEDIUM','Two components have incomplete metadata','Inventory','Add version and publisher details to the inventory.'),
        @('LOW','Support link is missing','Metadata','Include a support address in the next release.'),
        @('INFO','Publisher signature recorded','Signing','The sample build includes a publisher signature.'),
        @('INFO','Inventory exported','Inventory','The component list was saved with this report.')
    )
    $data = foreach ($d in $demo) {
        [pscustomobject]@{Severity=$d[0]; Title=$d[1]; Module=$d[2]; Description=$d[3]; Confidence='Sample'}
    }
} else {
    $path = [IO.Path]::Combine($directory,$files[$section])
    if ($section -eq 'Logs') {
        $data = foreach ($line in [IO.File]::ReadLines($path)) {
            if ($line.Trim()) { ConvertFrom-Json -InputObject $line }
        }
    } else {
        $data = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($path))
    }
    if ($section -eq 'Components') { $data = $data.components }
    if ($section -eq 'Profile') {
        $data = foreach ($prop in $data.PSObject.Properties) {
            [pscustomobject]@{Property=$prop.Name; Value=$prop.Value}
        }
    }
}
$counts = @{}
$rows = [Collections.Generic.List[object]]::new()
foreach ($entry in $data) {
    if ($null -eq $entry) { continue }
    $badge = $section
    $note = ''
    switch ($section) {
        Findings {
            $title = $entry.Title
            $badge = ([string]$entry.Severity).ToUpperInvariant()
            $note = (@($entry.Module,$entry.RuleId,$entry.Confidence) -ne $null) -join '  /  '
        }
        Components { $title=$entry.name; $badge=$entry.version; $note=$entry.type }
        Hardening { $title=$entry.DLL; $badge=$entry.Arch; $note="ASLR  $($entry.ASLR)    DEP  $($entry.DEP)" }
        Signing { $title=$entry.DLL; $badge=$entry.Status; $note=$entry.Signer }
        Profile { $title=$entry.Property; $badge=''; $note=[string]$entry.Value }
        Logs { $title=$entry.Message; $badge=$entry.Level; $note=$entry.Timestamp }
    }
    if (!$title) { $title = "$section record $($rows.Count+1)" }
    $ink = '#82CEEB'
    if ($badge -and $colors.Contains($badge)) { $ink = $colors[$badge] }
    if ($badge) { $counts[$badge]++ }
    $rows.Add([pscustomobject]@{
        Title=$title; Badge=$badge; Ink=$ink; Note=$note; Data=$entry
        Index="$title $badge $note $($entry.File) $($entry.Cwe)"
    })
}
[pscustomobject]@{Rows=$rows; Counts=$counts}
