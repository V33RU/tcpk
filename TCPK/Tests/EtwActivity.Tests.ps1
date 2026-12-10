#requires -Version 5.1
# Pester 5: the ETW activity analysers and the operator filter.
#
# These checks previously had no suite at all, and could not have had one: capture and analysis
# were the same function, so testing meant admin rights, a live ETW session and a 30-second
# sleep. Splitting them made the rule logic a pure function over records, which is what this
# pins. Records are made by New-TcpkEtwRecord, the constructor Read-TcpkEtwEvents uses, or have
# its shape. No ETW session is started anywhere in this file.
#
# The behaviour that matters most here is the negative one: an analyser must not claim an event
# it does not own. The DLL-probe and file-write analysers read the same provider over the same
# capture, so a probe leaking into the write report would double-count every hijack candidate.
#
# Host state the rules read is stood in for: the ACL of a directory or file (Get-TcpkFileAceList,
# as ACE records, because the SDDL parser of .NET exists on Windows only), which directories exist
# (Get-TcpkPlantGrants walks up to the nearest existing one), the Windows directories, the user
# profiles and the work folder. The decisions on top of them (which group holds which right, the
# Windows default of a place, the severity) run for real.

BeforeAll {
    $psd1 = Join-Path (Split-Path (Split-Path $PSCommandPath -Parent) -Parent) 'TCPK.psd1'
    Import-Module $psd1 -Force

    # Runs $Block in the module with the host stood in for. $Data:
    #   Acl       directory or file -> name of an ACL in $Std below, or 'DENY' (not read). A
    #             directory that is a key exists; any other does not.
    #   Expired   the time budget is used up
    #   Admin     what Get-TcpkAccountAdminState answers for the owner of a profile
    function Invoke-Etw {
        param([hashtable]$Data = @{}, [Parameter(Mandatory)][scriptblock]$Block)
        InModuleScope TCPK -Parameters @{ tData = $Data; tBlock = $Block } {
            param($tData, $tBlock)
            $sy = @('allow', 'S-1-5-18', 0x1F01FF, $false)
            $ba = @('allow', 'S-1-5-32-544', 0x1F01FF, $false)
            $rx = @('allow', 'S-1-5-32-545', 0x1200A9, $false)
            $Std = @{
                # Program Files, System32: standard users read and execute.
                'admin'    = @($sy, $ba, $rx)
                # What a ProgramData subfolder inherits: Users may create files and folders.
                'pdata'    = @($sy, $ba, $rx, @('allow', 'S-1-5-32-545', 0x116, $false))
                # Windows\Temp: Users may create files and folders, not read those of others.
                'wintemp'  = @($sy, $ba, @('allow', 'S-1-5-32-545', 0x100026, $false))
                # The system volume root: Authenticated Users may create folders.
                'root'     = @($sy, $ba, $rx, @('allow', 'S-1-5-11', 0x4, $false), @('allow', 'S-1-5-11', 0x1301BF, $true))
                # A profile: its owner, SYSTEM and Administrators.
                'profile'  = @($sy, $ba, @('allow', 'S-1-5-21-1-2-3-1001', 0x1F01FF, $false))
                # A folder a vendor opened up: Modify for Users.
                'open'     = @($sy, $ba, @('allow', 'S-1-5-32-545', 0x1301BF, $false))
            }
            $script:TT = @{ Acl = @{}; Expired = $false; Admin = 'no'; Std = $Std }
            foreach ($k in @($tData.Keys)) { $script:TT[$k] = $tData[$k] }

            Mock Get-TcpkMachineFixedEnv {
                [pscustomobject]@{ Ok = $true; Os64 = $true; Sources = @{}
                    Values = @{ SystemRoot = 'C:\Windows'; SystemDrive = 'C:'; ProgramData = 'C:\ProgramData'; ProgramFiles64 = 'C:\Program Files'; ProgramFiles86 = 'C:\Program Files (x86)' } }
            }
            Mock Get-TcpkServiceDllRemoteLink { $null }
            Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $false; Drives = @{}; Error = 'stand-in' } }
            Mock Test-TcpkCheckBudgetExpired { [bool]$script:TT.Expired }
            Mock Get-TcpkWorkDir { 'C:\TCPK\work\trace' }
            Mock Get-TcpkUserProfiles { [pscustomobject]@{ Ok = $true; Profiles = @([pscustomobject]@{ Sid = 'S-1-5-21-1-2-3-1001'; Dir = 'C:\Users\bob' }) } }
            Mock Get-TcpkAccountAdminState { "$($script:TT.Admin)" }
            Mock Get-TcpkFileAceList {
                $k = "$Path"
                if ($k.Length -gt 3) { $k = $k.TrimEnd('\') }
                $name = 'admin'
                if ($script:TT.Acl.ContainsKey($k)) { $name = "$($script:TT.Acl[$k])" }
                if ($name -eq 'DENY') { return [pscustomobject]@{ Ok = $false; NullDacl = $false; Aces = @() } }
                [pscustomobject]@{ Ok = $true; NullDacl = $false; Aces = @(foreach ($a in $script:TT.Std[$name]) {
                    [pscustomobject]@{ Type = $a[0]; Sid = $a[1]; Mask = [int]$a[2]; InheritOnly = [bool]$a[3]; ObjectInherit = $true } }) }
            }
            # Get-TcpkPlantGrants with the existence of a directory read from the Acl keys.
            Mock Get-TcpkPlantGrants {
                $leaf = Get-TcpkWinPathDir $Path
                $anchor = $leaf
                # Get-TcpkWinPathDir ends no directory with a backslash but a volume root.
                while ($anchor -and -not $script:TT.Acl.ContainsKey($anchor)) {
                    $up = Get-TcpkWinPathDir $anchor
                    if (-not $up -or $up -eq $anchor) { $anchor = ''; break }
                    $anchor = $up
                }
                if (-not $anchor) { return [pscustomobject]@{ Ok = $true; Anchor = $null; Needed = $null; Grants = @() } }
                $needed = 'AppendData/AddSubdirectory'
                if ($anchor -eq $leaf) { $needed = 'WriteData/AddFile' }
                $list = Get-TcpkFileAceList -Path $anchor
                $grants = @()
                if ($list.Ok) { $grants = @(Format-TcpkFileGrants -List $list -Bits $script:TcpkPlantRights -Want (0x000C0000 -bor $script:TcpkPlantRights[$needed])) }
                [pscustomobject]@{ Ok = [bool]$list.Ok; Anchor = $anchor; Needed = $needed; Grants = $grants }
            }

            $Dm = [pscustomobject]@{ Ok = $true; Drives = @{ 'C:' = '\Device\HarddiskVolume3' } }
            $Rec = {
                param([int]$Id, [int]$ProcId, [hashtable]$F, [string]$Prov = 'Microsoft-Windows-Kernel-File')
                New-TcpkEtwRecord -EventId $Id -Provider $Prov -RaisedBy $ProcId -Fields $F
            }
            # A Kernel-File create and its OperationEnd. The end is raised by PID 4, as a completion
            # in another context is.
            $Probe = {
                param([int]$ProcId, [string]$Path, [string]$Irp, [string]$St = '0xC0000034')
                & $Rec 12 $ProcId @{ Irp = $Irp; FileObject = "fo$Irp"; FileName = $Path; CreateOptions = '0x01000040' }
                & $Rec 24 4 @{ Irp = $Irp; Status = $St; ExtraInformation = '0' }
            }
            $Write = {
                param([int]$ProcId, [string]$Path, [string]$Irp, [string]$Opt = '0x02000040', [string]$St = '0x0', [string]$Info = '2')
                & $Rec 12 $ProcId @{ Irp = $Irp; FileObject = "fo$Irp"; FileName = $Path; CreateOptions = $Opt }
                & $Rec 24 $ProcId @{ Irp = $Irp; Status = $St; ExtraInformation = $Info }
            }
            $Cx = {
                param([string]$Class, [bool]$Priv, [bool]$Sure = $true, [string]$Sid = 'S-1-5-18', [string]$Name = 'acme', [string]$Image = '')
                [pscustomobject]@{ Name = $Name; Image = $Image; Context = [pscustomobject]@{
                    Class = $Class; Sid = $Sid; ElevatedBy = ''; Sure = $Sure; Integrity = 'System'; Privileged = $Priv
                    Tag = "process:${Name}:$Class"; Title = " ($Class)"; Text = "It runs as $Class." } }
            }
            & ([scriptblock]::Create($tBlock.ToString()))
        }
    }
}

Describe 'Test-TcpkEtwPathFilter: operator narrowing' {
    It 'keeps everything when neither Include nor Exclude is given' {
        InModuleScope TCPK {
            Test-TcpkEtwPathFilter -Path 'C:\anything\at\all.txt' | Should -BeTrue
        }
    }

    It 'requires a match against at least one Include pattern' {
        InModuleScope TCPK {
            Test-TcpkEtwPathFilter -Path 'C:\ProgramData\Acme\a.dat' -Include @('\\Acme\\') | Should -BeTrue
            Test-TcpkEtwPathFilter -Path 'C:\Users\bob\b.dat'        -Include @('\\Acme\\') | Should -BeFalse
        }
    }

    It 'drops a path matching any Exclude pattern' {
        InModuleScope TCPK {
            Test-TcpkEtwPathFilter -Path 'C:\app\trace.log' -Exclude @('\.log$') | Should -BeFalse
        }
    }

    It 'lets Exclude beat Include, because a silencer that Include can override is not one' {
        InModuleScope TCPK {
            Test-TcpkEtwPathFilter -Path 'C:\Acme\chatty.log' -Include @('\\Acme\\') -Exclude @('\.log$') |
                Should -BeFalse
        }
    }

    It 'keeps the event when a pattern is invalid, rather than manufacturing a clean result' {
        # A typo in a filter must never look like "nothing was found".
        InModuleScope TCPK {
            Test-TcpkEtwPathFilter -Path 'C:\a\b.txt' -Include @('[unclosed') | Should -BeTrue
        }
    }

    It 'drops an empty path' {
        InModuleScope TCPK { Test-TcpkEtwPathFilter -Path '' | Should -BeFalse }
    }
}

Describe 'Records and the pairing of a create with its OperationEnd' {
    It 'names the process an image load is about from the payload, not the header' {
        InModuleScope TCPK {
            $r = New-TcpkEtwRecord -EventId 5 -Provider 'Microsoft-Windows-Kernel-Process' -RaisedBy 4 -Fields @{ ProcessID = '812'; ImageName = '\Device\HarddiskVolume3\App\a.dll' }
            $r.Kind | Should -Be 'image'
            $r.ProcessId | Should -Be 812
            $r.RaisedBy | Should -Be 4
            $r.Path | Should -Be '\Device\HarddiskVolume3\App\a.dll'
        }
    }

    It 'gives a create the status of its OperationEnd, which carries no file name' {
        Invoke-Etw -Block {
            $ev = @(& $Probe 100 '\Device\HarddiskVolume3\App\x.dll' '0xa1' '3221225524')
            Join-TcpkEtwFileStatus -Events $ev
            $ev[0].Status | Should -Be '0xC0000034'
            $ev[1].Kind | Should -Be 'other'
        }
    }

    It 'pairs out of order completions by Irp, not by position' {
        Invoke-Etw -Block {
            $ev = @(
                & $Rec 12 100 @{ Irp = '0x1'; FileName = '\Device\HarddiskVolume3\App\a.dll' }
                & $Rec 12 100 @{ Irp = '0x2'; FileName = '\Device\HarddiskVolume3\App\b.dll' }
                & $Rec 24 100 @{ Irp = '0x2'; Status = '-1073741772' }
                & $Rec 24 100 @{ Irp = '0x1'; Status = '0' }
            )
            Join-TcpkEtwFileStatus -Events $ev
            $ev[0].Status | Should -Be '0x00000000'
            $ev[1].Status | Should -Be '0xC0000034'
        }
    }

    It 'pairs a reused Irp with the end that follows each create' {
        Invoke-Etw -Block {
            $ev = @(
                & $Rec 12 100 @{ Irp = '0x1'; FileName = '\Device\HarddiskVolume3\App\a.dll' }
                & $Rec 24 100 @{ Irp = '0x1'; Status = '0x0' }
                & $Rec 24 100 @{ Irp = '0x1'; Status = '0xC0000034' }
                & $Rec 12 100 @{ Irp = '0x1'; FileName = '\Device\HarddiskVolume3\App\b.dll' }
            )
            Join-TcpkEtwFileStatus -Events $ev
            $ev[0].Status | Should -Be '0x00000000'
            # The second end came before b.dll was asked for, so it is not b.dll's result.
            "$($ev[3].Status)" | Should -BeNullOrEmpty
        }
    }

    It 'reads NTSTATUS text in hex, decimal and signed form' {
        InModuleScope TCPK {
            ConvertTo-TcpkEtwUInt32 '0xC000003A' | Should -Be 3221225530
            ConvertTo-TcpkEtwUInt32 '3221225524' | Should -Be 3221225524
            ConvertTo-TcpkEtwUInt32 '-1073741772' | Should -Be 3221225524
            ConvertTo-TcpkEtwUInt32 'n/a' | Should -Be -1
        }
    }

    It 'keeps the end of a kept create raised by another process, and drops other ends' {
        Invoke-Etw -Block {
            $st = [pscustomobject]@{ Keep = (New-Object 'System.Collections.Generic.HashSet[int]'); Roots = (New-Object 'System.Collections.Generic.HashSet[int]')
                Pending = (New-Object 'System.Collections.Generic.HashSet[string]'); Follow = $false }
            [void]$st.Keep.Add(100); [void]$st.Roots.Add(100)
            Test-TcpkEtwKeep -State $st -Record (& $Rec 12 100 @{ Irp = '0xA'; FileName = 'x.dll' }) | Should -BeTrue
            Test-TcpkEtwKeep -State $st -Record (& $Rec 12 200 @{ Irp = '0xB'; FileName = 'y.dll' }) | Should -BeFalse
            Test-TcpkEtwKeep -State $st -Record (& $Rec 24 4 @{ Irp = '0xB'; Status = '0x0' }) | Should -BeFalse
            Test-TcpkEtwKeep -State $st -Record (& $Rec 24 4 @{ Irp = '0xA'; Status = '0x0' }) | Should -BeTrue
            # Paired once: a second end of the same Irp belongs to a later request.
            Test-TcpkEtwKeep -State $st -Record (& $Rec 24 4 @{ Irp = '0xA'; Status = '0x0' }) | Should -BeFalse
        }
    }

    It 'follows a child that starts and exits inside the window only when asked' {
        Invoke-Etw -Block {
            $kp = 'Microsoft-Windows-Kernel-Process'
            foreach ($follow in $true, $false) {
                $st = [pscustomobject]@{ Keep = (New-Object 'System.Collections.Generic.HashSet[int]'); Roots = (New-Object 'System.Collections.Generic.HashSet[int]')
                    Pending = (New-Object 'System.Collections.Generic.HashSet[string]'); Follow = $follow }
                [void]$st.Keep.Add(100); [void]$st.Roots.Add(100)
                $start = & $Rec 1 100 @{ ProcessID = '300'; ParentProcessID = '100'; ImageName = '\Device\HarddiskVolume3\App\helper.exe' } $kp
                $load = & $Rec 5 300 @{ ProcessID = '300'; ImageName = '\Device\HarddiskVolume3\App\p.dll' } $kp
                $probe = & $Rec 12 300 @{ Irp = '0xC'; FileName = '\Device\HarddiskVolume3\App\q.dll' }
                $stop = & $Rec 2 300 @{ ProcessID = '300' } $kp
                $after = & $Rec 12 300 @{ Irp = '0xD'; FileName = '\Device\HarddiskVolume3\App\r.dll' }
                $kept = @(foreach ($r in $start, $load, $probe, $stop, $after) { Test-TcpkEtwKeep -State $st -Record $r })
                if ($follow) { $kept | Should -Be @($true, $true, $true, $true, $false) }
                else { $kept | Should -Be @($false, $false, $false, $false, $false) }
            }
        }
    }

    It 'drops the events of a process that took the PID of a traced one that exited, a root included' {
        Invoke-Etw -Block {
            $kp = 'Microsoft-Windows-Kernel-Process'
            foreach ($follow in $true, $false) {
                $st = [pscustomobject]@{ Keep = (New-Object 'System.Collections.Generic.HashSet[int]'); Roots = (New-Object 'System.Collections.Generic.HashSet[int]')
                    Pending = (New-Object 'System.Collections.Generic.HashSet[string]'); Follow = $follow }
                foreach ($r in 100, 200) { [void]$st.Keep.Add($r); [void]$st.Roots.Add($r) }
                $mine = & $Rec 12 200 @{ Irp = '0x1'; FileName = '\Device\HarddiskVolume3\App\a.dll' }
                $stop = & $Rec 2 200 @{ ProcessID = '200' } $kp
                # PID 200 is free again and an unrelated process gets it.
                $other = & $Rec 1 999 @{ ProcessID = '200'; ParentProcessID = '999'; ImageName = '\Device\HarddiskVolume3\Windows\System32\svchost.exe' } $kp
                $probe = & $Rec 12 200 @{ Irp = '0x2'; FileName = '\Device\HarddiskVolume3\App\b.dll' }
                $load = & $Rec 5 200 @{ ProcessID = '200'; ImageName = '\Device\HarddiskVolume3\App\c.dll' } $kp
                @(foreach ($r in $mine, $stop, $other, $probe, $load) { Test-TcpkEtwKeep -State $st -Record $r }) | Should -Be @($true, $true, $false, $false, $false)
                $st.Keep.Contains(100) | Should -BeTrue
            }
        }
    }

    It 'reads an ETL: pairs across processes and follows a child' {
        Invoke-Etw -Block {
            $etl = Join-Path $TestDrive 'w.etl'
            [IO.File]::WriteAllText($etl, 'x')
            $mk = {
                param([string]$Prov, [int]$Id, [int]$Hdr, [hashtable]$F)
                $data = (@(foreach ($k in $F.Keys) { "<Data Name='$k'>$($F[$k])</Data>" }) -join '')
                $xml = "<Event><System><Provider Name='$Prov'/><EventID>$Id</EventID><Execution ProcessID='$Hdr' ThreadID='1'/></System><EventData>$data</EventData></Event>"
                $o = [pscustomobject]@{ ProviderName = $Prov; Id = $Id; ProcessId = $Hdr; TimeCreated = [datetime]'2026-12-09'; Message = '' }
                $o | Add-Member -MemberType ScriptMethod -Name ToXml -Value ([scriptblock]::Create("'$($xml.Replace("'", "''"))'"))
                $o
            }
            $kf = 'Microsoft-Windows-Kernel-File'; $kp = 'Microsoft-Windows-Kernel-Process'
            $script:TT.Win = @(
                & $mk $kp 1 100 @{ ProcessID = '300'; ParentProcessID = '100'; ImageName = '\Device\HarddiskVolume3\App\helper.exe' }
                & $mk $kf 12 300 @{ Irp = '0xE'; FileName = '\Device\HarddiskVolume3\App\q.dll'; CreateOptions = '0x01000040' }
                & $mk $kf 12 999 @{ Irp = '0xF'; FileName = '\Device\HarddiskVolume3\Other\z.dll' }
                & $mk $kf 24 4 @{ Irp = '0xE'; Status = '0xC0000034' }
                & $mk $kf 24 4 @{ Irp = '0xF'; Status = '0xC0000034' }
            )
            if (-not (Get-Command Get-WinEvent -ErrorAction SilentlyContinue)) {
                function script:Get-WinEvent { [CmdletBinding()] param([string]$Path, [switch]$Oldest) }
            }
            Mock Get-WinEvent { $script:TT.Win }
            $r = @(Read-TcpkEtwEvents -Etl $etl -ProcessIds @(100) -FollowChildren)
            @($r | ForEach-Object { $_.EventId }) | Should -Be @(1, 12, 24)
            $r[1].Status | Should -Be '0xC0000034'
            $r[1].ProcessId | Should -Be 300
            @(Read-TcpkEtwEvents -Etl $etl -ProcessIds @(100) | Where-Object { $_.Kind -eq 'file' }).Count | Should -Be 0
        }
    }

    It 'says so when the time budget ends the read of an ETL' {
        Invoke-Etw -Data @{ Expired = $true } -Block {
            $etl = Join-Path $TestDrive 'big.etl'
            [IO.File]::WriteAllText($etl, 'x')
            $script:TT.Win = @(1..1500 | ForEach-Object { [pscustomobject]@{ ProviderName = 'Microsoft-Windows-Kernel-File'; Id = 12; ProcessId = 999; TimeCreated = [datetime]'2026-12-09'; Message = '' } })
            if (-not (Get-Command Get-WinEvent -ErrorAction SilentlyContinue)) {
                function script:Get-WinEvent { [CmdletBinding()] param([string]$Path, [switch]$Oldest) }
            }
            Mock Get-WinEvent { $script:TT.Win }
            $st = @{}
            $null = Read-TcpkEtwEvents -Etl $etl -ProcessIds @(100) -Stats $st
            $st.Truncated | Should -BeTrue
            $st.Events | Should -Be 1500
        }
    }

    It 'reads no account off Windows' {
        Invoke-Etw -Block {
            Mock Test-TcpkIsWindows { $false }
            Mock Get-Process { throw 'must not be called' }
            $c = Get-TcpkEtwProcessContexts -ProcessIds @(100, 200)
            $c.Count | Should -Be 0
        }
    }

    It 'does not read the token of a PID that was reused after the window' {
        Invoke-Etw -Block {
            Mock Test-TcpkIsWindows { $true }
            Mock Get-Process { [pscustomobject]@{ Id = $Id; Name = 'other'; StartTime = [datetime]'2026-12-09 12:00' } }
            Mock Get-TcpkProcessLoaderContext { throw 'must not be called' }
            $c = Get-TcpkEtwProcessContexts -ProcessIds @(100) -NotAfter ([datetime]'2026-12-09 11:00')
            $c.Count | Should -Be 0
        }
    }

    It 'does not give a child that exited in the window the account of the process that took its PID' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Tools\Acme' = 'open' } } -Block {
            Mock Assert-TcpkWindows { $true }
            Mock Test-TcpkIsAdmin { $true }
            Mock Test-TcpkIsWindows { $true }
            Mock Get-TcpkProcessTreeId { $s = New-Object 'System.Collections.Generic.HashSet[int]'; [void]$s.Add(100); ,$s }
            Mock Start-TcpkEtwCapture { [pscustomobject]@{ Name = 's'; Etl = 'C:\x.etl'; Started = $true; Reason = ''; Providers = @('Microsoft-Windows-Kernel-File', 'Microsoft-Windows-Kernel-Process'); FailedProviders = @() } }
            Mock Stop-TcpkEtwCapture { }
            Mock Remove-TcpkEtl { '' }
            Mock Get-TcpkProcessImagePath { '' }
            Mock Get-TcpkDosDeviceMap { [pscustomobject]@{ Ok = $true; Drives = @{ 'C:' = '\Device\HarddiskVolume3' } } }
            # The target runs as the user. Its child 300 exits inside the window, and a LocalSystem
            # process started before the window ended now holds PID 300.
            Mock Get-Process {
                if ($Id -eq 100) { return [pscustomobject]@{ Id = 100; Name = 'acme'; ProcessName = 'acme'; StartTime = (Get-Date).AddHours(-1); MainModule = $null } }
                if ($Id -eq 300) { return [pscustomobject]@{ Id = 300; Name = 'svchost'; ProcessName = 'svchost'; StartTime = (Get-Date).AddSeconds(-1) } }
            }
            Mock Get-TcpkProcessLoaderContext {
                $c = 'none-found'; $priv = $false; $sid = 'S-1-5-21-1-2-3-1001'
                if ($Process.Id -eq 300) { $c = 'system'; $priv = $true; $sid = 'S-1-5-18' }
                [pscustomobject]@{ Class = $c; Sid = $sid; ElevatedBy = ''; Sure = $true; Integrity = 'x'; Privileged = $priv; Tag = "process:$($Process.Name):$c"; Title = " ($c)"; Text = "It runs as $c." }
            }
            $kp = 'Microsoft-Windows-Kernel-Process'
            $script:TT.Recs = @(
                & $Rec 1 100 @{ ProcessID = '300'; ParentProcessID = '100'; ImageName = '\Device\HarddiskVolume3\Tools\Acme\helper.exe' } $kp
                & $Probe 300 '\Device\HarddiskVolume3\Tools\Acme\x.dll' '0x90'
                & $Rec 2 300 @{ ProcessID = '300' } $kp
            )
            Mock Read-TcpkEtwEvents { $script:TT.Recs }
            $f = @(Invoke-TcpkActivityTrace -ProcessId 100 -Seconds 0 -IncludeChildren -Check DllSearch 6>$null)
            $hit = @($f | Where-Object { $_.RuleId -eq 'dll-search.name-not-found' })
            $hit.Count | Should -Be 1
            $hit[0].Evidence | Should -Match 'loader-class=unknown;'
            $hit[0].Evidence | Should -Not -Match 'boundary=true'
            Should -Invoke Get-TcpkProcessLoaderContext -Times 0 -Exactly -Scope It -ParameterFilter { $Process.Id -eq 300 }
        }
    }
}

Describe 'ConvertTo-TcpkDllSearchFinding' {
    It 'reports only a .dll that returned STATUS_OBJECT_NAME_NOT_FOUND' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\app' = 'open' } } -Block {
            $ev = @(
                [pscustomobject]@{ EventId=12; Kind='file'; ProcessId=100; Path='C:\app\missing.dll'; Status='0xC0000034'; ValueName=$null }
                [pscustomobject]@{ Kind='file'; EventId=12; ProcessId=100; Path='C:\app\present.dll'; Status='0x0';        ValueName=$null }
                [pscustomobject]@{ Kind='file'; EventId=12; ProcessId=100; Path='C:\app\notes.txt';   Status='0xC0000034'; ValueName=$null }
            )
            $f = @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'app')
            $f.Count | Should -Be 1
            $f[0].RuleId | Should -Be 'dll-search.name-not-found'
            # The account of the process was not given: never boundary=true.
            $f[0].Severity | Should -Be 'HIGH'
            $f[0].Evidence | Should -Not -Match 'boundary=true'
            $f[0].Confidence | Should -Be 'Inferred'   # probe measured, the loader as its origin not
            $f[0].File | Should -Be 'C:\app\missing.dll'
        }
    }

    It 'names the PID that actually raised the event, which may be a child' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\app' = 'open' } } -Block {
            $ev = @([pscustomobject]@{ EventId=12; Kind='file'; ProcessId=4242; Path='C:\app\x.dll'; Status='0xC0000034'; ValueName=$null })
            (@(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'app')[0]).Evidence | Should -Match '^PID=4242;'
        }
    }

    It 'deduplicates a probe repeated in a loop' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\app' = 'open' } } -Block {
            $ev = 1..5 | ForEach-Object {
                [pscustomobject]@{ EventId=12; Kind='file'; ProcessId=100; Path='C:\app\x.dll'; Status='0xC0000034'; ValueName=$null }
            }
            @(ConvertTo-TcpkDllSearchFinding -Events @($ev) -ProcName 'app').Count | Should -Be 1
        }
    }

    It 'honours Exclude' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\app' = 'open' } } -Block {
            $ev = @([pscustomobject]@{ EventId=12; Kind='file'; ProcessId=100; Path='C:\app\x.dll'; Status='0xC0000034'; ValueName=$null })
            @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'app' -Exclude @('\\app\\')).Count | Should -Be 0
        }
    }

    It 'maps the device path of a probe to its drive and reads the ACL of that directory' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Tools\Acme' = 'open' } } -Block {
            $ev = @(& $Probe 100 '\Device\HarddiskVolume3\Tools\Acme\version.dll' '0x10')
            $f = @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true) })
            $f.Count | Should -Be 1
            $f[0].File | Should -Be 'C:\Tools\Acme\version.dll'
            $f[0].Subject | Should -Be 'C:\Tools\Acme'
            $f[0].Evidence | Should -Match 'plant-dir=C:\\Tools\\Acme;'
            $f[0].Evidence | Should -Match 'status=0xC0000034;'
            Should -Invoke Get-TcpkPlantGrants -Times 1 -Exactly -Scope It -ParameterFilter { $Path -eq 'C:\Tools\Acme\version.dll' }
        }
    }

    It 'reports a probe of a missing directory (PATH NOT FOUND) that a standard user can create' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\' = 'open' } } -Block {
            $ev = @(& $Probe 100 '\Device\HarddiskVolume3\Acme\bin\x.dll' '0x11' '0xC000003A')
            $f = @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true) })
            $f.Count | Should -Be 1
            $f[0].Evidence | Should -Match 'status=0xC000003A;'
            $f[0].Evidence | Should -Match 'creatable-under=C:'
        }
    }

    It 'grades by the account of the probing process: <Case>' -ForEach @(
        @{ Case = 'LocalSystem'; Class = 'system'; Priv = $true; Sure = $true; Sev = 'HIGH'; Boundary = $true }
        @{ Case = 'a service account'; Class = 'service-account'; Priv = $true; Sure = $true; Sev = 'HIGH'; Boundary = $true }
        @{ Case = 'elevated, reason not read'; Class = 'elevated'; Priv = $false; Sure = $false; Sev = 'HIGH'; Boundary = $false }
        @{ Case = 'the user who starts it'; Class = 'none-found'; Priv = $false; Sure = $true; Sev = 'MEDIUM'; Boundary = $false }
    ) {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Tools\Acme' = 'open' }; Want = $_ } -Block {
            $w = $script:TT.Want
            $ev = @(& $Probe 100 '\Device\HarddiskVolume3\Tools\Acme\x.dll' '0x12')
            $f = @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx $w.Class $w.Priv $w.Sure) })
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be $w.Sev
            $f[0].Confidence | Should -Be 'Inferred'
            ($f[0].Evidence -match 'boundary=true') | Should -Be $w.Boundary
            $f[0].Evidence | Should -Match "loader-class=$($w.Class);"
        }
    }

    It 'leaves out KnownDLLs, API set names and the Windows directories' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\App' = 'open'; 'C:\Windows\System32' = 'open' } } -Block {
            $ev = @(
                & $Probe 100 '\Device\HarddiskVolume3\App\kernel32.dll' '0x20'
                & $Probe 100 '\Device\HarddiskVolume3\App\api-ms-win-core-file-l1-1-0.dll' '0x21'
                & $Probe 100 '\Device\HarddiskVolume3\Windows\System32\acmehelper.dll' '0x22'
            )
            @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true) }).Count | Should -Be 0
            Should -Invoke Get-TcpkPlantGrants -Times 0 -Exactly -Scope It
        }
    }

    It 'never opens a probe on a share, and says it was not judged' {
        Invoke-Etw -Block {
            $ev = @(& $Probe 100 '\Device\Mup\srv\tools\x.dll' '0x30')
            $f = @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true) })
            $f.Count | Should -Be 1
            $f[0].RuleId | Should -Be 'dll-search.not-evaluated'
            $f[0].Confidence | Should -Be 'Skipped'
            $f[0].Evidence | Should -Match 'srv\\tools, not opened'
            Should -Invoke Get-TcpkPlantGrants -Times 0 -Exactly -Scope It
        }
    }

    It 'does not judge a device path the drive table could not map' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\App' = 'open' } } -Block {
            $ev = @(& $Probe 100 '\Device\HarddiskVolume7\App\x.dll' '0x31')
            $f = @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'acme' -DriveMap $Dm)
            @($f | ForEach-Object { $_.RuleId }) | Should -Be @('dll-search.not-evaluated')
            Should -Invoke Get-TcpkPlantGrants -Times 0 -Exactly -Scope It
        }
    }

    It 'does not count a directory whose ACL was not read as closed' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\App' = 'DENY' } } -Block {
            $ev = @(& $Probe 100 '\Device\HarddiskVolume3\App\x.dll' '0x32')
            $f = @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true) })
            @($f | ForEach-Object { $_.RuleId }) | Should -Be @('dll-search.not-evaluated')
            $f[0].Evidence | Should -Match 'permissions of C:\\App not read'
        }
    }

    It 'says nothing above INFO for a healthy install: <Case>' -ForEach @(
        @{ Case = 'Program Files, run as SYSTEM'; Dir = 'C:\Program Files\Acme'; Acl = 'admin'; Class = 'system'; Priv = $true; Rule = 'dll-search.probe-dirs-closed' }
        @{ Case = 'the profile of the user who runs it'; Dir = 'C:\Users\bob\AppData\Local\Acme'; Acl = 'profile'; Class = 'none-found'; Priv = $false; Rule = 'dll-search.probe-dirs-closed'; Sid = 'S-1-5-21-1-2-3-1001' }
        @{ Case = 'a ProgramData subfolder with the Windows default, user process'; Dir = 'C:\ProgramData\Acme'; Acl = 'pdata'; Class = 'none-found'; Priv = $false; Rule = 'dll-search.name-not-found' }
        @{ Case = 'Windows\Temp, user process'; Dir = 'C:\Windows\Temp'; Acl = 'wintemp'; Class = 'none-found'; Priv = $false; Rule = 'dll-search.name-not-found' }
        @{ Case = 'a missing folder on the volume root, user process'; Dir = 'C:\Acme'; Acl = ''; Class = 'none-found'; Priv = $false; Rule = 'dll-search.name-not-found' }
    ) {
        $acl = @{ 'C:\' = 'root' }
        if ($_.Acl) { $acl[$_.Dir] = $_.Acl }
        Invoke-Etw -Data @{ Acl = $acl; Want = $_ } -Block {
            $w = $script:TT.Want
            $ev = @(& $Probe 100 ('\Device\HarddiskVolume3' + $w.Dir.Substring(2) + '\x.dll') '0x40')
            $sid = 'S-1-5-18'
            if ($w.Sid) { $sid = $w.Sid }
            $f = @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx $w.Class $w.Priv $true $sid) })
            @($f | ForEach-Object { $_.RuleId }) | Should -Be @($w.Rule)
            @($f | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
            if ($w.Rule -eq 'dll-search.name-not-found') { $f[0].Evidence | Should -Match 'acl=windows-default' }
        }
    }

    It 'reports LocalSystem probing the profile of a user, without a boundary when that user is an administrator' {
        foreach ($admin in 'no', 'yes') {
            Invoke-Etw -Data @{ Acl = @{ 'C:\Users\bob\AppData\Local\Acme' = 'profile' }; Admin = $admin } -Block {
                $ev = @(& $Probe 100 '\Device\HarddiskVolume3\Users\bob\AppData\Local\Acme\x.dll' '0x42')
                $f = @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true) })
                @($f | ForEach-Object { $_.RuleId }) | Should -Be @('dll-search.name-not-found')
                $f[0].Evidence | Should -Match '\(profile owner\); writer-is-admin='
                if ($script:TT.Admin -eq 'yes') {
                    $f[0].Severity | Should -Be 'INFO'
                    $f[0].Evidence | Should -Not -Match 'boundary=true'
                } else {
                    $f[0].Severity | Should -Be 'HIGH'
                    $f[0].Evidence | Should -Match 'boundary=true'
                }
            }
        }
    }

    It 'keeps a Windows default grant at HIGH when the prober runs as SYSTEM' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\ProgramData\Acme' = 'pdata' } } -Block {
            $ev = @(& $Probe 100 '\Device\HarddiskVolume3\ProgramData\Acme\x.dll' '0x41')
            $f = @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true) })
            $f[0].Severity | Should -Be 'HIGH'
            $f[0].Evidence | Should -Match 'boundary=true'
            $f[0].Evidence | Should -Match 'acl=windows-default'
        }
    }

    It 'gives two processes of different weight that probe one directory different Dimensions' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Tools\Acme' = 'open' } } -Block {
            $ev = @(
                & $Probe 100 '\Device\HarddiskVolume3\Tools\Acme\x.dll' '0x50'
                & $Probe 200 '\Device\HarddiskVolume3\Tools\Acme\x.dll' '0x51'
            )
            $f = @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true); 200 = (& $Cx 'none-found' $false $true 'S-1-5-21-1-2-3-1001') })
            $f.Count | Should -Be 2
            @($f | ForEach-Object { "$($_.Subject)|$($_.Dimension)" } | Select-Object -Unique).Count | Should -Be 2
        }
    }

    It 'ties a probe of the program directory to the target, and one elsewhere only by the trace' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Tools\Acme' = 'open'; 'C:\Other' = 'open' } } -Block {
            $ev = @(
                & $Probe 100 '\Device\HarddiskVolume3\Tools\Acme\x.dll' '0x55'
                & $Probe 100 '\Device\HarddiskVolume3\Other\x.dll' '0x56'
            )
            $ctx = @{ 100 = (& $Cx 'system' $true $true 'S-1-5-18' 'svc' 'C:\Tools\Acme\svc.exe') }
            $f = @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts $ctx)
            @($f | Where-Object { $_.Subject -eq 'C:\Tools\Acme' })[0].AttributionBasis | Should -Be 'established-footprint'
            "$(@($f | Where-Object { $_.Subject -eq 'C:\Other' })[0].AttributionBasis)" | Should -BeNullOrEmpty
        }
    }

    It 'reads each directory once and stops at the cap, saying so' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\A' = 'open'; 'C:\B' = 'open' } } -Block {
            $ev = @(
                & $Probe 100 '\Device\HarddiskVolume3\A\x.dll' '0x60'
                & $Probe 100 '\Device\HarddiskVolume3\A\y.dll' '0x61'
                & $Probe 100 '\Device\HarddiskVolume3\B\x.dll' '0x62'
            )
            $f = @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -MaxDirs 1 -Contexts @{ 100 = (& $Cx 'system' $true) })
            @($f | ForEach-Object { $_.RuleId } | Sort-Object) | Should -Be @('dll-search.name-not-found', 'dll-search.not-evaluated')
            @($f | Where-Object { $_.RuleId -eq 'dll-search.name-not-found' })[0].Evidence | Should -Match 'names=2;'
            Should -Invoke Get-TcpkPlantGrants -Times 1 -Exactly -Scope It
        }
    }

    It 'reads no ACL once the time budget is used up' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\A' = 'open' }; Expired = $true } -Block {
            $ev = @(& $Probe 100 '\Device\HarddiskVolume3\A\x.dll' '0x63')
            $f = @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'acme' -DriveMap $Dm)
            @($f | ForEach-Object { $_.RuleId }) | Should -Be @('dll-search.not-evaluated')
            Should -Invoke Get-TcpkPlantGrants -Times 0 -Exactly -Scope It
        }
    }

    It 'names a child by the image its start event named' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Tools\Acme' = 'open' } } -Block {
            $ev = @(
                & $Rec 1 100 @{ ProcessID = '300'; ParentProcessID = '100'; ImageName = '\Device\HarddiskVolume3\Tools\Acme\updater.exe' } 'Microsoft-Windows-Kernel-Process'
                & $Probe 300 '\Device\HarddiskVolume3\Tools\Acme\x.dll' '0x70'
            )
            $f = @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'acme' -DriveMap $Dm)
            $f[0].Title | Should -Match '^updater \(PID 300\)'
        }
    }
}

Describe 'ConvertTo-TcpkPrivilegedWriteFinding' {
    It 'reports a file LocalSystem created in a directory standard users can add files to' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\ProgramData\Acme\logs' = 'pdata' } } -Block {
            $ev = @(& $Write 100 '\Device\HarddiskVolume3\ProgramData\Acme\logs\svc.log' '0x1')
            $f = @(ConvertTo-TcpkPrivilegedWriteFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true) })
            $f.Count | Should -Be 1
            $f[0].RuleId | Should -Be 'redirect.privileged-write-user-dir'
            $f[0].Severity | Should -Be 'HIGH'
            $f[0].Confidence | Should -Be 'Inferred'
            $f[0].Evidence | Should -Match '^PID=100; ops=create;'
            $f[0].Evidence | Should -Match 'writer-class=system'
            $f[0].Evidence | Should -Match 'acl=windows-default'
            $f[0].Evidence | Should -Not -Match 'boundary=true'
        }
    }

    It 'grades an elevated or service-account writer MEDIUM, and INFO on a Windows default grant when not privileged' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Tools\Acme' = 'open'; 'C:\ProgramData\Acme' = 'pdata' } } -Block {
            $ev = @(
                & $Write 100 '\Device\HarddiskVolume3\Tools\Acme\a.dat' '0x2'
                & $Write 100 '\Device\HarddiskVolume3\ProgramData\Acme\b.dat' '0x3'
                & $Write 200 '\Device\HarddiskVolume3\Tools\Acme\c.dat' '0x4'
            )
            $f = @(ConvertTo-TcpkPrivilegedWriteFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{
                100 = (& $Cx 'elevated' $false $true 'S-1-5-21-1-2-3-1001'); 200 = (& $Cx 'service-account' $true $true 'S-1-5-20') })
            $by = @{}
            foreach ($x in $f) { $by["$($x.Evidence -replace '^PID=(\d+);.*$', '$1')|$($x.Subject)"] = $x.Severity }
            $by['100|C:\Tools\Acme'] | Should -Be 'MEDIUM'
            $by['100|C:\ProgramData\Acme'] | Should -Be 'INFO'
            $by['200|C:\Tools\Acme'] | Should -Be 'MEDIUM'
        }
    }

    It 'does not report a process of the user who runs it' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Tools\Acme' = 'open' } } -Block {
            $ev = @(& $Write 100 '\Device\HarddiskVolume3\Tools\Acme\a.dat' '0x5')
            @(ConvertTo-TcpkPrivilegedWriteFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'none-found' $false $true 'S-1-5-21-1-2-3-1001') }).Count | Should -Be 0
        }
    }

    It 'does not count an open that writes nothing, or a create that failed' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Tools\Acme' = 'open' } } -Block {
            $ev = @(
                & $Write 100 '\Device\HarddiskVolume3\Tools\Acme\read.dat' '0x6' '0x01000040'
                & $Write 100 '\Device\HarddiskVolume3\Tools\Acme\openif.dat' '0x7' '0x03000040' '0x0' '1'
                & $Write 100 '\Device\HarddiskVolume3\Tools\Acme\denied.dat' '0x8' '0x02000040' '0xC0000022'
            )
            $f = @(ConvertTo-TcpkPrivilegedWriteFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true) })
            @($f | Where-Object { $_.RuleId -eq 'redirect.privileged-write-user-dir' }).Count | Should -Be 0
        }
    }

    It 'counts FILE_OPEN_IF by what its end says it did' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Tools\Acme' = 'open' } } -Block {
            $ev = @(& $Write 100 '\Device\HarddiskVolume3\Tools\Acme\new.dat' '0x9' '0x03000040' '0x0' '2')
            $f = @(ConvertTo-TcpkPrivilegedWriteFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true) })
            $f[0].Evidence | Should -Match 'ops=create;'
        }
    }

    It 'names a Write, a delete and a rename through the create that opened the file' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Tools\Acme' = 'open' } } -Block {
            $ev = @(
                & $Write 100 '\Device\HarddiskVolume3\Tools\Acme\cfg.dat' '0xA' '0x01000040'
                & $Rec 16 100 @{ FileObject = 'fo0xA'; IoSize = '10' }
                & $Rec 26 100 @{ FileObject = 'fo0xB'; FilePath = '\Device\HarddiskVolume3\Tools\Acme\old.dat' }
                & $Rec 14 100 @{ FileObject = 'fo0xA' }
                # The FileObject was closed: a later Write on that address is another file.
                & $Rec 19 100 @{ FileObject = 'fo0xA' }
            )
            $f = @(ConvertTo-TcpkPrivilegedWriteFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true) })
            $f.Count | Should -Be 1
            $f[0].Evidence | Should -Match 'ops=delete,write;'
            $f[0].Evidence | Should -Match 'files=cfg\.dat, old\.dat;'
        }
    }

    It 'leaves out the work folder of this tool, ETL files and the Windows directories' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\TCPK\work\run' = 'open'; 'C:\Tools\Acme' = 'open'; 'C:\Windows\System32' = 'open' } } -Block {
            $ev = @(
                & $Write 100 '\Device\HarddiskVolume3\TCPK\work\run\out.json' '0xC'
                & $Write 100 '\Device\HarddiskVolume3\Tools\Acme\trace.etl' '0xD'
                & $Write 100 '\Device\HarddiskVolume3\Windows\System32\acme.cfg' '0xE'
            )
            @(ConvertTo-TcpkPrivilegedWriteFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true) }).Count | Should -Be 0
        }
    }

    It 'does not judge the write of a process whose account was not read' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Tools\Acme' = 'open' } } -Block {
            $ev = @(& $Write 100 '\Device\HarddiskVolume3\Tools\Acme\a.dat' '0xF')
            $f = @(ConvertTo-TcpkPrivilegedWriteFinding -Events $ev -ProcName 'acme' -DriveMap $Dm)
            @($f | ForEach-Object { $_.RuleId }) | Should -Be @('redirect.not-evaluated')
            $f[0].Evidence | Should -Match 'account of the process not read'
            Should -Invoke Get-TcpkPlantGrants -Times 0 -Exactly -Scope It
        }
    }

    It 'reports LocalSystem writing in the profile of a user, at INFO when that user is an administrator' {
        foreach ($admin in 'no', 'yes') {
            Invoke-Etw -Data @{ Acl = @{ 'C:\Users\bob\AppData\Local\Acme' = 'profile' }; Admin = $admin } -Block {
                $ev = @(& $Write 100 '\Device\HarddiskVolume3\Users\bob\AppData\Local\Acme\state.json' '0x10')
                $f = @(ConvertTo-TcpkPrivilegedWriteFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true) })
                $f.Count | Should -Be 1
                $f[0].RuleId | Should -Be 'redirect.privileged-write-user-dir'
                $f[0].Evidence | Should -Match '\(profile owner\); writer-is-admin='
                if ($script:TT.Admin -eq 'yes') { $f[0].Severity | Should -Be 'INFO' } else { $f[0].Severity | Should -Be 'HIGH' }
            }
        }
    }

    It 'does not report an elevated process writing in the profile of its own user' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Users\bob\AppData\Local\Acme' = 'profile' } } -Block {
            $ev = @(& $Write 100 '\Device\HarddiskVolume3\Users\bob\AppData\Local\Acme\state.json' '0x11')
            $f = @(ConvertTo-TcpkPrivilegedWriteFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'elevated' $false $true 'S-1-5-21-1-2-3-1001') })
            @($f | ForEach-Object { $_.RuleId }) | Should -Be @('redirect.write-dirs-closed')
        }
    }

    It 'never opens a write on a share' {
        Invoke-Etw -Block {
            $ev = @(& $Write 100 '\Device\Mup\srv\drop\a.dat' '0x12')
            $f = @(ConvertTo-TcpkPrivilegedWriteFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true) })
            @($f | ForEach-Object { $_.RuleId }) | Should -Be @('redirect.not-evaluated')
            Should -Invoke Get-TcpkPlantGrants -Times 0 -Exactly -Scope It
        }
    }

    It 'says nothing above INFO for a service writing in Program Files' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Program Files\Acme' = 'admin' } } -Block {
            $ev = @(& $Write 100 '\Device\HarddiskVolume3\Program Files\Acme\state.db' '0x13')
            $f = @(ConvertTo-TcpkPrivilegedWriteFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true) })
            @($f | ForEach-Object { $_.RuleId }) | Should -Be @('redirect.write-dirs-closed')
            $f[0].Severity | Should -Be 'INFO'
        }
    }
}

Describe 'ConvertTo-TcpkImageLoadFinding' {
    It 'reports a module LocalSystem loaded that a standard user can overwrite' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Tools\Acme'= 'admin'; 'C:\Tools\Acme\plug.dll' = 'open' } } -Block {
            $kp = 'Microsoft-Windows-Kernel-Process'
            $ev = @(
                & $Rec 5 4 @{ ProcessID = '100'; ImageName = '\Device\HarddiskVolume3\Tools\Acme\svc.exe' } $kp
                & $Rec 5 4 @{ ProcessID = '100'; ImageName = '\Device\HarddiskVolume3\Tools\Acme\plug.dll' } $kp
                & $Rec 5 4 @{ ProcessID = '100'; ImageName = '\Device\HarddiskVolume3\Windows\System32\kernel32.dll' } $kp
            )
            $ctx = @{ 100 = (& $Cx 'system' $true $true 'S-1-5-18' 'svc' 'C:\Tools\Acme\svc.exe') }
            $f = @(ConvertTo-TcpkImageLoadFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts $ctx)
            $f.Count | Should -Be 1
            $f[0].RuleId | Should -Be 'loaded.non-system-path'
            $f[0].Severity | Should -Be 'HIGH'
            $f[0].Confidence | Should -Be 'Confirmed'
            $f[0].Evidence | Should -Match '^PID=100; how=overwrite;'
            $f[0].Evidence | Should -Match 'boundary=true'
            $f[0].Evidence | Should -Match 'source=etw-image-load'
            $f[0].Dimension | Should -Be 'loaded-module-replace-system-HIGH-Confirmed'
        }
    }

    It 'grades a module of a process that exited before its account was read as a lead without a boundary' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Tools\Acme\plug.dll' = 'open' } } -Block {
            $ev = @(& $Rec 5 4 @{ ProcessID = '300'; ImageName = '\Device\HarddiskVolume3\Tools\Acme\plug.dll' } 'Microsoft-Windows-Kernel-Process')
            $f = @(ConvertTo-TcpkImageLoadFinding -Events $ev -ProcName 'acme' -DriveMap $Dm)
            $f[0].Severity | Should -Be 'HIGH'
            $f[0].Confidence | Should -Be 'Inferred'
            $f[0].Evidence | Should -Not -Match 'boundary=true'
            $f[0].Evidence | Should -Match 'loader-class=unknown'
        }
    }

    It 'reports a program directory that takes new files once, at the grade of the peer' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Tools\Acme' = 'open' } } -Block {
            $kp = 'Microsoft-Windows-Kernel-Process'
            $ev = @(
                & $Rec 1 50 @{ ProcessID = '100'; ParentProcessID = '50'; ImageName = '\Device\HarddiskVolume3\Tools\Acme\app.exe' } $kp
                & $Rec 5 4 @{ ProcessID = '100'; ImageName = '\Device\HarddiskVolume3\Tools\Acme\a.dll' } $kp
                & $Rec 5 4 @{ ProcessID = '100'; ImageName = '\Device\HarddiskVolume3\Tools\Acme\b.dll' } $kp
            )
            # Files inherit nothing writable here: the directory takes new files only.
            Mock Get-TcpkFileReplaceGrants { [pscustomobject]@{ Ok = $true; Dir = 'C:\Tools\Acme'; Overwrite = @(); Swap = @(); AddOnly = @('BUILTIN\Users -> WriteData/AddFile') } }
            $f = @(ConvertTo-TcpkImageLoadFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'none-found' $false $true 'S-1-5-21-1-2-3-1001') })
            $f.Count | Should -Be 1
            $f[0].Evidence | Should -Match 'how=add;'
            $f[0].Evidence | Should -Match 'modules=2;'
            $f[0].Severity | Should -Be 'LOW'
            $f[0].Confidence | Should -Be 'Inferred'
        }
    }

    It 'records modules nobody else can write, and does not count unread ones as checked' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Program Files\Acme' = 'admin'; 'C:\Tools\Locked' = 'DENY' } } -Block {
            $kp = 'Microsoft-Windows-Kernel-Process'
            $ev = @(
                & $Rec 5 4 @{ ProcessID = '100'; ImageName = '\Device\HarddiskVolume3\Program Files\Acme\core.dll' } $kp
                & $Rec 5 4 @{ ProcessID = '100'; ImageName = '\Device\HarddiskVolume3\Tools\Locked\x.dll' } $kp
                & $Rec 5 4 @{ ProcessID = '100'; ImageName = '\Device\Mup\srv\share\y.dll' } $kp
            )
            $f = @(ConvertTo-TcpkImageLoadFinding -Events $ev -ProcName 'acme' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true) })
            @($f | ForEach-Object { $_.RuleId } | Sort-Object) | Should -Be @('loaded.acl-unreadable', 'loaded.non-system-path-checked')
            @($f | Where-Object { $_.Severity -ne 'INFO' }).Count | Should -Be 0
            $un = @($f | Where-Object { $_.RuleId -eq 'loaded.acl-unreadable' })[0]
            $un.Evidence | Should -Match 'not-read=2;'
            $un.Evidence | Should -Match 'y\.dll \(on the share'
            # Nothing on the share is opened, not even for its ACL.
            Should -Invoke Get-TcpkFileAceList -Times 0 -Exactly -Scope It -ParameterFilter { $Path -like '*y.dll' -or $Path -like '*srv*' }
        }
    }
}

Describe 'ConvertTo-TcpkFileActivityFinding' {
    It 'grades a credential-named write HIGH and Inferred (name match only)' {
        InModuleScope TCPK {
            $ev = @([pscustomobject]@{ EventId=12; Kind='file'; ProcessId=100; Path='C:\Users\bob\AppData\Roaming\app\token.dat'; Status='0x0'; ValueName=$null })
            $f = @(ConvertTo-TcpkFileActivityFinding -Events $ev -ProcName 'app')
            $f.Count | Should -Be 1
            $f[0].RuleId | Should -Be 'file.write-credential-name'
            $f[0].Severity | Should -Be 'HIGH'
            $f[0].Confidence | Should -Be 'Inferred'
        }
    }

    It 'grades a plain user-writable-path write INFO and Inferred, since most apps do it legitimately' {
        InModuleScope TCPK {
            $ev = @([pscustomobject]@{ EventId=12; Kind='file'; ProcessId=100; Path='C:\Users\bob\AppData\Local\app\cache.bin'; Status='0x0'; ValueName=$null })
            $f = @(ConvertTo-TcpkFileActivityFinding -Events $ev -ProcName 'app')
            $f[0].RuleId | Should -Be 'file.write-user-writable-path'
            $f[0].Severity | Should -Be 'INFO'
            $f[0].Confidence | Should -Be 'Inferred'
        }
    }

    It 'does NOT claim a DLL probe that belongs to the dll-search analyser' {
        # Both analysers read the same provider over the same capture now, so a probe leaking
        # in here would double-count every hijack candidate as a write as well.
        InModuleScope TCPK {
            $ev = @([pscustomobject]@{ EventId=12; Kind='file'; ProcessId=100; Path='C:\Temp\missing.dll'; Status='0xC0000034'; ValueName=$null })
            @(ConvertTo-TcpkFileActivityFinding -Events $ev -ProcName 'app').Count | Should -Be 0
        }
    }

    It 'does not report a create whose OperationEnd failed' {
        Invoke-Etw -Block {
            $ev = @(
                & $Probe 100 'C:\Users\bob\AppData\Roaming\app\token.dat' '0x1' '0xC0000022'
                & $Probe 100 'C:\Temp\x.dll' '0x2' '0xC000003A'
            )
            @(ConvertTo-TcpkFileActivityFinding -Events $ev -ProcName 'app').Count | Should -Be 0
        }
    }

    It 'skips OS and ETW noise paths' {
        InModuleScope TCPK {
            $ev = @(
                [pscustomobject]@{ EventId=12; Kind='file'; ProcessId=100; Path='C:\Windows\System32\kernel32.dll'; Status='0x0'; ValueName=$null }
                [pscustomobject]@{ EventId=12; Kind='file'; ProcessId=100; Path='C:\Temp\TCPK-Activity-ab12cd34.etl'; Status='0x0'; ValueName=$null }
            )
            @(ConvertTo-TcpkFileActivityFinding -Events $ev -ProcName 'app').Count | Should -Be 0
        }
    }

    It 'flags a write outside the install tree when InstallDir is known' {
        InModuleScope TCPK {
            $ev = @([pscustomobject]@{ EventId=12; Kind='file'; ProcessId=100; Path='\Device\HarddiskVolume2\Data\out.bin'; Status='0x0'; ValueName=$null })
            $f = @(ConvertTo-TcpkFileActivityFinding -Events $ev -ProcName 'app' -InstallDir 'c:\program files\app')
            $f.Count | Should -Be 1
            $f[0].RuleId | Should -Be 'file.write-outside-install'
        }
    }

    It 'reports nothing at all when InstallDir is unknown and the path is unremarkable' {
        InModuleScope TCPK {
            $ev = @([pscustomobject]@{ EventId=12; Kind='file'; ProcessId=100; Path='C:\Data\out.bin'; Status='0x0'; ValueName=$null })
            @(ConvertTo-TcpkFileActivityFinding -Events $ev -ProcName 'app').Count | Should -Be 0
        }
    }
}

Describe 'ConvertTo-TcpkRegistryFinding' {
    It 'reads only write-shaped event ids, not reads or opens' {
        InModuleScope TCPK {
            $ev = @(
                [pscustomobject]@{ Kind='registry'; EventId=5;  ProcessId=100; Path='\REGISTRY\MACHINE\Software\Microsoft\Windows\CurrentVersion\Run'; ValueName='App'; Status=$null }
                [pscustomobject]@{ Kind='registry'; EventId=10; ProcessId=100; Path='\REGISTRY\MACHINE\Software\Microsoft\Windows\CurrentVersion\Run'; ValueName='App'; Status=$null }
            )
            @(ConvertTo-TcpkRegistryFinding -Events $ev -ProcName 'app').Count | Should -Be 1
        }
    }

    It 'grades a credential-named value HIGH under reg.write.credential' {
        InModuleScope TCPK {
            $ev = @([pscustomobject]@{ Kind='registry'; EventId=5; ProcessId=100; Path='\REGISTRY\USER\S-1-5-21\Software\Acme'; ValueName='ApiToken'; Status=$null })
            $f = @(ConvertTo-TcpkRegistryFinding -Events $ev -ProcName 'app')
            $f[0].RuleId | Should -Be 'reg.write.credential'
            $f[0].Severity | Should -Be 'HIGH'
            $f[0].Confidence | Should -Be 'Inferred'
        }
    }

    It 'grades a persistence path INFO and Inferred, not a finding in its own right' {
        InModuleScope TCPK {
            $ev = @([pscustomobject]@{ Kind='registry'; EventId=13; ProcessId=100; Path='\REGISTRY\MACHINE\System\CurrentControlSet\Services\AcmeSvc'; ValueName=''; Status=$null })
            $f = @(ConvertTo-TcpkRegistryFinding -Events $ev -ProcName 'app')
            $f[0].RuleId | Should -Be 'reg.write.persistence-path'
            $f[0].Severity | Should -Be 'INFO'
            $f[0].Confidence | Should -Be 'Inferred'
        }
    }

    It 'ignores a write to an unremarkable key' {
        InModuleScope TCPK {
            $ev = @([pscustomobject]@{ Kind='registry'; EventId=5; ProcessId=100; Path='\REGISTRY\USER\S-1-5-21\Software\Acme\WindowPos'; ValueName='Left'; Status=$null })
            @(ConvertTo-TcpkRegistryFinding -Events $ev -ProcName 'app').Count | Should -Be 0
        }
    }

    It 'deduplicates the same op on the same key and value' {
        InModuleScope TCPK {
            $ev = 1..4 | ForEach-Object {
                [pscustomobject]@{ Kind='registry'; EventId=5; ProcessId=100; Path='\REGISTRY\MACHINE\Software\Microsoft\Windows\CurrentVersion\Run'; ValueName='App'; Status=$null }
            }
            @(ConvertTo-TcpkRegistryFinding -Events @($ev) -ProcName 'app').Count | Should -Be 1
        }
    }
}

Describe 'Get-TcpkProcessTreeId' {
    It 'always contains the process itself' {
        InModuleScope TCPK {
            $t = Get-TcpkProcessTreeId -ProcessId $PID
            $t.Contains($PID) | Should -BeTrue
        }
    }

    It 'returns a set, so a repeated call cannot double-count a PID' {
        InModuleScope TCPK {
            (Get-TcpkProcessTreeId -ProcessId $PID).GetType().Name | Should -Be 'HashSet`1'
        }
    }
}

Describe 'Invoke-TcpkActivityTrace off Windows' {
    It 'starts no session and reports nothing as measured' {
        InModuleScope TCPK {
            Mock Test-TcpkIsWindows { $false }
            Mock Start-TcpkEtwCapture { throw 'must not be called' }
            $f = @(Invoke-TcpkActivityTrace -ProcessId $PID -Seconds 0 3>$null)
            @($f | Where-Object { $_.Confidence -ne 'Skipped' }).Count | Should -Be 0
            Should -Invoke Start-TcpkEtwCapture -Times 0 -Exactly -Scope It
        }
    }
}

Describe 'Analysers do not read the other provider' {
    # Invoke-TcpkActivityTrace runs one session carrying the file AND registry providers, so
    # every analyser now sees both kinds of record. Before Kind existed, a registry key called
    # ApiToken matched the file analyser's credential-name pattern and was reported as a file
    # write, and a file event that happened to carry event id 5, 6, 13 or 14 was reported as a
    # registry write. Both were invented findings with the wrong rule id.

    It 'does not report a registry key as a credential-named file write' {
        InModuleScope TCPK {
            $ev = @([pscustomobject]@{ Kind='registry'; EventId=5; ProcessId=100
                    Path='\REGISTRY\USER\S-1-5-21\Software\Acme\ApiToken'; ValueName='v'; Status=$null })
            @(ConvertTo-TcpkFileActivityFinding -Events $ev -ProcName 'app').Count | Should -Be 0
        }
    }

    It 'does not report a file path as a registry write when the event id collides' {
        InModuleScope TCPK {
            $ev = @([pscustomobject]@{ Kind='file'; EventId=5; ProcessId=100
                    Path='C:\Users\bob\AppData\Local\app\password.dat'; ValueName=$null; Status='0x0' })
            @(ConvertTo-TcpkRegistryFinding -Events $ev -ProcName 'app').Count | Should -Be 0
        }
    }

    It 'does not treat a registry key ending in .dll as a hijack probe' {
        Invoke-Etw -Block {
            $ev = @([pscustomobject]@{ Kind='registry'; EventId=5; ProcessId=100
                    Path='\REGISTRY\MACHINE\Software\Acme\loader.dll'; ValueName='p'; Status='0xC0000034' })
            @(ConvertTo-TcpkDllSearchFinding -Events $ev -ProcName 'app').Count | Should -Be 0
        }
    }

    It 'does not treat an image load or a registry event as a privileged write' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\Tools\Acme' = 'open' } } -Block {
            $ev = @(
                & $Rec 5 4 @{ ProcessID = '100'; ImageName = '\Device\HarddiskVolume3\Tools\Acme\x.dll' } 'Microsoft-Windows-Kernel-Process'
                [pscustomobject]@{ Kind='registry'; EventId=12; ProcessId=100; Path='\REGISTRY\MACHINE\Software\Acme'; ValueName='p'; Status=$null; Fields = @{ CreateOptions = '0x02000000' } }
            )
            @(ConvertTo-TcpkPrivilegedWriteFinding -Events $ev -ProcName 'app' -DriveMap $Dm -Contexts @{ 100 = (& $Cx 'system' $true) }).Count | Should -Be 0
        }
    }

    It 'still reports each kind through its own analyser from one mixed capture' {
        Invoke-Etw -Data @{ Acl = @{ 'C:\app' = 'open' } } -Block {
            $mixed = @(
                [pscustomobject]@{ Kind='file'; EventId=12; ProcessId=100; Path='C:\app\x.dll'; Status='0xC0000034'; ValueName=$null }
                [pscustomobject]@{ Kind='registry'; EventId=5; ProcessId=100; Path='\REGISTRY\MACHINE\Software\Microsoft\Windows\CurrentVersion\Run'; ValueName='App'; Status=$null }
            )
            @(ConvertTo-TcpkDllSearchFinding -Events $mixed -ProcName 'app').Count | Should -Be 1
            @(ConvertTo-TcpkRegistryFinding -Events $mixed -ProcName 'app').Count | Should -Be 1
        }
    }
}
