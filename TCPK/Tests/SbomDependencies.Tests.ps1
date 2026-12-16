#requires -Version 5.1
BeforeAll {
    Import-Module (Join-Path (Split-Path $PSScriptRoot -Parent) 'TCPK.psd1') -Force
    function New-InventoryRow([string]$File, [string]$Ref) {
        [pscustomobject]@{
            Name = $Ref; Version = '1'; BomRef = $Ref; Type = 'library'
            Path = (Join-Path $TestDrive $File); Machine = 332
            ImportNames = @(); AssemblyIdentity = ''; AssemblyReferences = @()
            Purl = "pkg:generic/$Ref@1"; Managed = $false
        }
    }
}

Describe 'CycloneDX shipped dependency relationships' {
    It 'uses static imports, ignores self and external references and preserves singleton arrays' {
        $exe = New-InventoryRow 'Demo.exe' 'Demo@1'
        $exe.ImportNames = @('LIB.dll','lib.dll','other.dll','external.dll','Demo.exe')
        $lib = New-InventoryRow 'lib.dll' 'Lib'
        $other = New-InventoryRow 'other.dll' 'Other'
        $other.Machine = 34404
        $copy = New-InventoryRow 'sub/lib.dll' 'Lib'
        $path = Join-Path $TestDrive 'imports.json'
        Export-TcpkSbom -Components @($exe,$lib,$other,$copy) -Profile ([pscustomobject]@{
            Name='Demo'; Version='1'; MainExecutable='Demo.exe'
        }) -OutFile $path | Out-Null
        $bom = Get-Content $path -Raw | ConvertFrom-Json
        $bom.dependencies.Count | Should -Be 1
        $bom.dependencies[0].ref | Should -Be 'Demo@1'
        $bom.dependencies[0].dependsOn.GetType().IsArray | Should -BeTrue
        $bom.dependencies[0].dependsOn | Should -Be @('Lib')
        $bom.metadata.component.'bom-ref' | Should -Not -Be 'Demo@1'
        $bom.metadata.component.properties[0].value | Should -Be 'Demo@1'
        @($bom.components.'bom-ref' | Sort-Object -Unique).Count | Should -Be 4
        $copy.BomRef | Should -Be 'Lib'
    }

    It 'matches full identities and declines ambiguous, wrong-version and unshipped references' {
        $exe = New-InventoryRow 'Demo.exe' 'Demo'
        $exe.AssemblyReferences = @('X, Version=1.0.0.0','Y, Version=1.0.0.0','Z, Version=1.0.0.0')
        $a = New-InventoryRow 'a/X.dll' 'A'
        $a.AssemblyIdentity = 'X, Version=1.0.0.0'
        $b = New-InventoryRow 'b/X.dll' 'B'
        $b.AssemblyIdentity = $a.AssemblyIdentity
        $y = New-InventoryRow 'Y.dll' 'Y'
        $y.AssemblyIdentity = 'Y, Version=2.0.0.0'
        $path = Join-Path $TestDrive 'ambiguous.json'
        Export-TcpkSbom -Components @($exe,$a,$b,$y) -OutFile $path | Out-Null
        (Get-Content $path -Raw | ConvertFrom-Json).dependencies | Should -BeNullOrEmpty
        $b.Path = Join-Path $TestDrive 'X.dll'
        Export-TcpkSbom -Components @($exe,$a,$b,$y) -OutFile $path | Out-Null
        (Get-Content $path -Raw | ConvertFrom-Json).dependencies[0].dependsOn | Should -Be @('B')
    }

    It 'reads real managed references for both export paths without inventing transitive links' {
        $dir = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'compiled')
        $leaf = Join-Path $dir.FullName 'Leaf.dll'
        $mid = Join-Path $dir.FullName 'Middle.dll'
        $top = Join-Path $dir.FullName 'Top.dll'
        Add-Type -TypeDefinition 'public class Leaf { public static int Read(){return 2;} }' -OutputAssembly $leaf
        Add-Type -TypeDefinition 'public class Middle { public static int Read(){return Leaf.Read();} }' -ReferencedAssemblies $leaf -OutputAssembly $mid
        Add-Type -TypeDefinition 'public class Top { public static int Read(){return Middle.Read();} }' -ReferencedAssemblies $mid -OutputAssembly $top
        $path = Join-Path $TestDrive 'managed.json'
        $cached = @(& (Get-Module TCPK) { param($p) Get-TcpkSbomComponents -Path $p } $dir.FullName)
        foreach ($argsForExport in @(@{Path=$dir.FullName},@{Components=$cached})) {
            Export-TcpkSbom @argsForExport -OutFile $path | Out-Null
            $bom = Get-Content $path -Raw | ConvertFrom-Json
            $bom.dependencies.Count | Should -Be 2
            $links = @{}
            foreach ($edge in $bom.dependencies) { $links[$edge.ref] = $edge.dependsOn }
            $ids = @{}
            foreach ($c in $bom.components) { $ids[$c.name] = $c.'bom-ref' }
            $links[$ids.Top] | Should -Be @($ids.Middle)
            $links[$ids.Middle] | Should -Be @($ids.Leaf)
        }
    }
}

Describe 'Runtime SBOM module observations' {
    It 'runtime observations use scoped process paths' {
      InModuleScope TCPK {
        # Exact paths exclude same-named external files.
            $process = [pscustomobject]@{
                Id=456; StartTime=[datetime]'2026-01-01'
                MainModule=[pscustomobject]@{FileName='C:\fixture\demo.exe'}
            }
            $process | Add-Member ScriptMethod Dispose {}
            Mock Get-Process { $process }
            Mock Get-TcpkProcessModulePaths {
                [pscustomobject]@{Complete=$true;NoPath=0;Modules=@(
                    [pscustomobject]@{Path='C:\fixture\plugin.dll'},
                    [pscustomobject]@{Path='C:\elsewhere\other.dll'})}
            }
            $inv=@(
                [pscustomobject]@{Path='C:\fixture\demo.exe';BomRef='exe'},
                [pscustomobject]@{Path='C:\fixture\plugin.dll';BomRef='plugin'},
                [pscustomobject]@{Path='C:\fixture\other.dll';BomRef='other'})
            $r=Get-TcpkSbomRuntimeDependencies $inv demo
            $r.State | Should -Be 'snapshot'
            $r.Rows[0].dependsOn | Should -Be @('plugin')
            $r.Rows[0].processId | Should -Be 456
            $r.Rows[0].observedAt | Should -Not -BeNullOrEmpty
            $process.MainModule.FileName='C:\elsewhere\demo.exe'
            (Get-TcpkSbomRuntimeDependencies $inv demo).Rows.Count | Should -Be 0
      }
    }
    It 'reports missing processes without edges' {
      InModuleScope TCPK {
            Mock Get-Process { @() }
            (Get-TcpkSbomRuntimeDependencies @() '').State | Should -Be 'not-requested'
            (Get-TcpkSbomRuntimeDependencies @() 'missing').State | Should -Be 'no-matching-process'
      }
    }
}
