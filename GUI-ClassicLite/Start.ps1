#requires -Version 5.1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
try {
    $root = Split-Path $PSScriptRoot -Parent
    $window = [Windows.Markup.XamlReader]::Parse([IO.File]::ReadAllText("$PSScriptRoot\Window.xaml"))
    $ui = @{}
    foreach ($id in 'Open Recent Sample Classic Folder Nav Heading Source Cards Clear Query Records Empty Status Copy Detail'.Split()) {
        $ui[$id] = $window.FindName($id)
    }
    $files = [ordered]@{
        Findings='findings.json'; Profile='profile.json'; Components='sbom.cdx.json'
        Hardening='hardening.json'; Signing='signing.json'; Logs='run.jsonl'
    }
    $colors = [ordered]@{Critical='#FF849B'; High='#FFB38B'; Medium='#F1CE78'; Low='#8CCAFB'; Info='#B4ACFF'}
    $state = @{Directory=''; Level='All'; Busy=$false; Model=$null}
    $cards = @{}
    $poll = [Windows.Threading.DispatcherTimer]::new()
    $poll.Interval = [TimeSpan]::FromMilliseconds(80)
    $delay = [Windows.Threading.DispatcherTimer]::new()
    $delay.Interval = [TimeSpan]::FromMilliseconds(180)

    function Show-Rows {
        $delay.Stop()
        if ($state.Busy -or !$state.Model) { return }
        $query = $ui.Query.Text.Trim()
        $rows = $state.Model.Rows
        if ($query -or $state.Level -ne 'All') {
            $visible = [Collections.Generic.List[object]]::new()
            foreach ($row in $rows) {
                if ($state.Level -ne 'All' -and $row.Badge -ne $state.Level) { continue }
                if ($query -and $row.Index.IndexOf($query,[StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
                $visible.Add($row)
            }
            $rows = $visible
        }
        foreach ($key in $cards.Keys) {
            $cards[$key].Button.Background = if ($key -eq $state.Level) { '#30455B' } else { '#1B2333' }
        }
        $ui.Records.ItemsSource = $rows
        $ui.Empty.Text = if (!$state.Model.Rows.Count) { 'No records in this section.' } elseif (!$rows.Count) { 'No matches. Reset the filters to see all records.' } else { '' }
        $ui.Empty.IsHitTestVisible = $false
        if ($rows.Count) {
            $ui.Records.SelectedIndex = 0
            $ui.Records.ScrollIntoView($rows[0])
        }
        $ui.Status.Text = "$($rows.Count) of $($state.Model.Rows.Count) records     /     Drop a report folder or findings.json to open"
    }

    function Set-Busy($busy) {
        $state.Busy = $busy
        foreach ($key in 'Open','Recent','Sample','Nav','Query','Clear','Cards') { $ui[$key].IsEnabled = !$busy }
    }

    function Read-Section {
        $section = $ui.Nav.SelectedItem
        if (!$section -or $state.Busy) { return }
        Set-Busy $true
        $state.Model = $null
        $state.Level = 'All'
        $ui.Query.Clear()
        $ui.Heading.Text = $section
        $ui.Records.ItemsSource = $null
        $ui.Detail.Clear()
        $ui.Copy.IsEnabled = $false
        $ui.Cards.Visibility = 'Collapsed'
        $ui.Empty.Text = 'Loading...'
        $ui.Status.Text = "Reading $($files[$section])"
        $state.Worker = [PowerShell]::Create()
        [void]$state.Worker.AddScript([IO.File]::ReadAllText("$PSScriptRoot\Read.ps1")).AddArgument($state.Directory).AddArgument($section).AddArgument($files).AddArgument($colors)
        $state.Pending = $state.Worker.BeginInvoke()
        $poll.Start()
    }

    $poll.Add_Tick({
        if (!$state.Pending.IsCompleted) { return }
        $poll.Stop()
        try {
            $result = $state.Worker.EndInvoke($state.Pending)
            if (!$result.Count) { throw 'The report reader returned no data.' }
            $state.Model = $result[0]
            if ($ui.Nav.SelectedItem -eq 'Findings') {
                $ui.Cards.Visibility = 'Visible'
                foreach ($key in $cards.Keys) {
                    $n = if ($key -eq 'All') { $state.Model.Rows.Count } else { [int]$state.Model.Counts[$key] }
                    $cards[$key].Count.Text = [string]$n
                }
            }
        } catch {
            $ui.Empty.Text = $_.Exception.GetBaseException().Message
            $ui.Status.Text = 'Unable to read this section. Select another report or section.'
        } finally {
            $state.Worker.Dispose()
            $state.Worker = $null
            $state.Pending = $null
            Set-Busy $false
        }
        Show-Rows
    })

    function Open-Run([string]$directory) {
        if ($state.Busy) { return }
        if ($directory -and ![IO.File]::Exists([IO.Path]::Combine($directory,'findings.json'))) {
            $ui.Status.Text = 'Choose a report folder containing findings.json.'
            return
        }
        $state.Directory = $directory
        $ui.Folder.IsEnabled = [bool]$directory
        $ui.Source.Text = if ($directory) { $directory } else { 'Sample report   /   Fictional data. Open a report to inspect your own results.' }
        $ui.Source.ToolTip = $ui.Source.Text
        $ui.Nav.Items.Clear()
        foreach ($section in $files.Keys) {
            if ($section -eq 'Findings' -or ($directory -and [IO.File]::Exists([IO.Path]::Combine($directory,$files[$section])))) {
                [void]$ui.Nav.Items.Add($section)
            }
        }
        $ui.Nav.SelectedIndex = 0
    }

    function Select-Report {
        if ($state.Busy) { return }
        $dialog = [Microsoft.Win32.OpenFileDialog]::new()
        $dialog.Filter = 'TCPK report|findings.json'
        if ([IO.Directory]::Exists("$root\work\out")) { $dialog.InitialDirectory = "$root\work\out" }
        if ($dialog.ShowDialog($window)) { Open-Run ([IO.Path]::GetDirectoryName($dialog.FileName)) }
    }

    foreach ($key in (@('All') + @($colors.Keys))) {
        $btn = [Windows.Controls.Button]::new()
        $btn.Tag = $key
        $btn.Margin = '0,0,8,0'
        $btn.Padding = '8,9'
        $stack = [Windows.Controls.StackPanel]::new()
        $count = [Windows.Controls.TextBlock]::new()
        $count.FontSize = 23
        $count.FontWeight = 'SemiBold'
        $count.HorizontalAlignment = 'Center'
        $caption = [Windows.Controls.TextBlock]::new()
        $caption.Text = $key
        $caption.FontSize = 13
        $caption.Foreground = if ($key -eq 'All') { '#7DE4CA' } else { $colors[$key] }
        [void]$stack.Children.Add($count)
        [void]$stack.Children.Add($caption)
        $btn.Content = $stack
        $btn.Add_Click({ $state.Level = $this.Tag; Show-Rows })
        $cards[$key] = @{Button=$btn; Count=$count}
        [void]$ui.Cards.Children.Add($btn)
    }
    $ui.Nav.Add_SelectionChanged({ Read-Section })
    $ui.Records.Add_SelectionChanged({
        $row = $ui.Records.SelectedItem
        $ui.Copy.IsEnabled = $null -ne $row
        $ui.Detail.Clear()
        if (!$row) { return }
        $lines = foreach ($p in $row.Data.PSObject.Properties) {
            if ($null -eq $p.Value -or [string]$p.Value -eq '') { continue }
            $value = if ($p.Value -is [string] -or $p.Value -is [ValueType]) { $p.Value } else { ConvertTo-Json -InputObject $p.Value -Depth 12 }
            "$($p.Name.ToUpperInvariant())`r`n$value"
        }
        $ui.Detail.Text = $lines -join "`r`n`r`n"
        $ui.Detail.ScrollToHome()
    })
    $delay.Add_Tick({ Show-Rows })
    $ui.Query.Add_TextChanged({ $delay.Stop(); $delay.Start() })
    $ui.Clear.Add_Click({ $state.Level='All'; $ui.Query.Clear(); Show-Rows })
    $ui.Copy.Add_Click({
        try { [Windows.Clipboard]::SetText($ui.Detail.Text); $ui.Status.Text='Details copied.' }
        catch { $ui.Status.Text='Clipboard busy. Try again.' }
    })
    $ui.Open.Add_Click({ Select-Report })
    $ui.Sample.Add_Click({ Open-Run '' })
    $ui.Classic.Add_Click({ Start-Process -FilePath "$root\TCPK.bat" -WorkingDirectory $root })
    $ui.Folder.Add_Click({ Start-Process explorer.exe -ArgumentList ('"' + $state.Directory + '"') })
    $ui.Recent.Add_Click({
        $last = Get-ChildItem -LiteralPath "$root\work\out" -Directory -ErrorAction SilentlyContinue |
            Where-Object { [IO.File]::Exists([IO.Path]::Combine($_.FullName,'findings.json')) } |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($last) { Open-Run $last.FullName } else { $ui.Status.Text='No saved runs found in work\out. Open a report or launch Classic.' }
    })
    $window.Add_Drop({
        param($sender,$eventArgs)
        if ($eventArgs.Data.GetDataPresent([Windows.DataFormats]::FileDrop)) {
            $path = $eventArgs.Data.GetData([Windows.DataFormats]::FileDrop)[0]
            if ([IO.Directory]::Exists($path)) { Open-Run $path }
            elseif ([IO.Path]::GetFileName($path) -eq 'findings.json') { Open-Run ([IO.Path]::GetDirectoryName($path)) }
            else { $ui.Status.Text='Drop a report folder or findings.json.' }
        }
    })
    $window.Add_PreviewKeyDown({
        param($sender,$eventArgs)
        if ([Windows.Input.Keyboard]::Modifiers -eq 'Control') {
            if ($eventArgs.Key -eq 'F') { [void]$ui.Query.Focus(); $ui.Query.SelectAll(); $eventArgs.Handled=$true }
            if ($eventArgs.Key -eq 'O') { $eventArgs.Handled=$true; Select-Report }
        }
    })
    $window.Add_ContentRendered({ if (!$ui.Nav.Items.Count) { Open-Run '' } })
    [void]$window.ShowDialog()
} catch {
    [void][Windows.MessageBox]::Show($_.Exception.GetBaseException().Message,'TCPK Classic Lite')
} finally {
    if ($poll) { $poll.Stop(); $delay.Stop() }
    if ($state.Worker) { $state.Worker.Dispose() }
}
