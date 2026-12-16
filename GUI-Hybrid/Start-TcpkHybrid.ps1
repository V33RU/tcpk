#requires -Version 5.1
<#
.SYNOPSIS
    TCPK Hybrid GUI (preview): a WinForms window that hosts a local web page in WebView2.

.DESCRIPTION
    Start it with TCPK-Hybrid.bat (Windows PowerShell 5.1) or "TCPK-Hybrid.bat 7"
    (PowerShell 7). The classic GUI (TCPK.bat, Start-TCPKGui.ps1) is unchanged and still the
    reference front end.

    The page is served from GUI-Hybrid\web through a virtual host (https://tcpk.local/) and
    talks to this script only through postMessage. The bridge (HybridBridge.ps1) checks every
    message against a fixed command allowlist; the audit itself runs in a separate worker
    process (HybridScan.ps1), the same way both existing GUIs run it.

.PARAMETER Dev
    Enables DevTools (F12), the default context menu and browser accelerator keys, and logs
    bridge traffic to work\run\hybrid-<date>.log.
#>
param([switch]$Dev)

$script:HybridTitle = 'TCPK - Hybrid GUI (preview)'
$script:DevMode = [bool]$Dev
$script:RuntimeUrl = 'https://developer.microsoft.com/microsoft-edge/webview2/'

# --- 1. Windows only. There is no message box anywhere else. ------------------------------
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    [Console]::Error.WriteLine('The TCPK hybrid GUI runs on Windows only.')
    exit 1
}

try {
    Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
    Add-Type -AssemblyName System.Drawing -ErrorAction Stop
} catch {
    [Console]::Error.WriteLine('Windows Forms could not be loaded: ' + $_.Exception.Message)
    exit 1
}

# Before any control exists: unhandled UI exceptions go to the ThreadException handler
# below instead of the default crash dialog.
try { [System.Windows.Forms.Application]::SetUnhandledExceptionMode([System.Windows.Forms.UnhandledExceptionMode]::CatchException) } catch { }
try { [System.Windows.Forms.Application]::EnableVisualStyles() } catch { }

function Show-HybridBox {
    param(
        [string]$Text,
        [System.Windows.Forms.MessageBoxButtons]$Buttons = [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]$Icon = [System.Windows.Forms.MessageBoxIcon]::Error
    )
    try {
        if ($null -ne $script:Form -and -not $script:Form.IsDisposed) {
            return [System.Windows.Forms.MessageBox]::Show([System.Windows.Forms.IWin32Window]$script:Form, $Text, $script:HybridTitle, $Buttons, $Icon)
        }
        return [System.Windows.Forms.MessageBox]::Show($Text, $script:HybridTitle, $Buttons, $Icon)
    } catch {
        [Console]::Error.WriteLine($Text)
        return $null
    }
}

# --- 2. Locate the tool and load the bridge ----------------------------------------------
$script:HybridDir = $PSScriptRoot
if (-not $script:HybridDir) {
    [void](Show-HybridBox 'Start the hybrid GUI with TCPK-Hybrid.bat (the script folder could not be found).')
    exit 1
}
$script:Root = [IO.Path]::GetDirectoryName($script:HybridDir.TrimEnd('\', '/'))
$script:LogPath = [IO.Path]::Combine($script:Root, 'work', 'run', ('hybrid-' + (Get-Date).ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) + '.log'))

try {
    . ([IO.Path]::Combine($script:HybridDir, 'HybridBridge.ps1'))
    . ([IO.Path]::Combine($script:HybridDir, 'HybridScan.ps1'))
} catch {
    [void](Show-HybridBox ('The hybrid GUI files are incomplete: ' + $_.Exception.Message))
    exit 1
}

function Write-HostLog {
    param([AllowNull()][AllowEmptyString()][string]$Text)
    Write-HybridLogFile -Path $script:LogPath -Text $Text -Max 500
}

[System.Windows.Forms.Application]::add_ThreadException({
    param($sender, $e)
    try {
        $m = 'unknown error'
        if ($e -and $e.Exception) { $m = $e.Exception.Message }
        Write-HostLog ('unhandled UI exception: ' + $m)
        [void](Show-HybridBox ('Something went wrong: ' + (Get-HybridSafeText $m 300) + "`r`n`r`nDetails: " + $script:LogPath))
    } catch { }
})

Write-HostLog ('starting (PowerShell ' + $PSVersionTable.PSVersion + ', Dev=' + $script:DevMode + ')')
$script:Layout = Get-HybridLayout -Root $script:Root

# --- 3. Startup checks --------------------------------------------------------------------
if ([Threading.Thread]::CurrentThread.ApartmentState -ne [Threading.ApartmentState]::STA) {
    [void](Show-HybridBox 'The hybrid GUI needs a single-threaded apartment (STA). Start it with TCPK-Hybrid.bat.')
    exit 1
}
if (-not [Environment]::Is64BitProcess) {
    [void](Show-HybridBox 'The hybrid GUI needs 64-bit PowerShell (the shipped WebView2 loader is x64). Start it with TCPK-Hybrid.bat.')
    exit 1
}
if (-not [IO.File]::Exists($script:Layout.Module)) {
    [void](Show-HybridBox ('The TCPK module was not found at:' + "`r`n" + $script:Layout.Module + "`r`n`r`nKeep the whole TCPK folder together."))
    exit 1
}
$script:IndexHtml = [IO.Path]::Combine($script:Layout.WebDir, 'index.html')
if (-not [IO.File]::Exists($script:IndexHtml)) {
    [void](Show-HybridBox ('The hybrid GUI page was not found at:' + "`r`n" + $script:IndexHtml))
    exit 1
}

function Start-HybridClassicGui {
    try {
        $classic = $script:Layout.Classic
        if (-not [IO.File]::Exists($classic)) { [void](Show-HybridBox ('The classic GUI was not found at: ' + $classic)); return }
        if ($classic.IndexOf('"') -ge 0) { return }
        $ps = [IO.Path]::Combine($env:SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
        if (-not [IO.File]::Exists($ps)) { [void](Show-HybridBox ('Windows PowerShell was not found at: ' + $ps)); return }
        # One element per argument; the script path is quoted because Start-Process joins
        # the elements with spaces and the tool folder may contain spaces.
        $argv = @('-NoLogo', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-WindowStyle', 'Hidden', '-File', ('"' + $classic + '"'))
        Start-Process -FilePath $ps -ArgumentList $argv -WindowStyle Hidden -ErrorAction Stop
        Write-HostLog 'started the classic GUI'
    } catch {
        Write-HostLog ('could not start the classic GUI: ' + $_.Exception.Message)
        [void](Show-HybridBox ('The classic GUI could not be started: ' + $_.Exception.Message))
    }
}

function Show-HybridRuntimeMissing {
    param([string]$Detail)
    Write-HostLog ('WebView2 Runtime not available: ' + $Detail)
    $text = "The Microsoft Edge WebView2 Runtime was not found on this machine. The hybrid GUI needs it.`r`n`r`n" +
            "Install the Evergreen WebView2 Runtime from:`r`n$($script:RuntimeUrl)`r`n`r`n" +
            "Open the classic TCPK GUI instead?"
    $ans = Show-HybridBox $text 'YesNo' 'Warning'
    if ($ans -eq [System.Windows.Forms.DialogResult]::Yes) { Start-HybridClassicGui }
}

# --- 4. WebView2 assemblies and the loader -------------------------------------------------
$libSub = 'net462'
if ($PSVersionTable.PSEdition -eq 'Core') { $libSub = 'netcoreapp3.0' }
$coreDll = [IO.Path]::Combine($script:Layout.LibDir, $libSub, 'Microsoft.Web.WebView2.Core.dll')
$winFormsDll = [IO.Path]::Combine($script:Layout.LibDir, $libSub, 'Microsoft.Web.WebView2.WinForms.dll')
$loaderDir = [IO.Path]::Combine($script:Layout.LibDir, 'win-x64')
foreach ($need in @($coreDll, $winFormsDll, [IO.Path]::Combine($loaderDir, 'WebView2Loader.dll'))) {
    if (-not [IO.File]::Exists($need)) {
        [void](Show-HybridBox ('A WebView2 SDK file is missing:' + "`r`n" + $need))
        exit 1
    }
}
try {
    Add-Type -LiteralPath $coreDll -ErrorAction Stop
    Add-Type -LiteralPath $winFormsDll -ErrorAction Stop
} catch {
    Write-HostLog ('loading the WebView2 assemblies failed: ' + $_.Exception.Message)
    [void](Show-HybridBox ('The WebView2 SDK assemblies could not be loaded: ' + $_.Exception.Message + "`r`n`r`nIf the folder came from a downloaded zip, run Unblock-File on GUI-Hybrid\lib and try again."))
    exit 1
}

# This tool audits DLL search-order hijacks, so the loader is pinned to the shipped copy and
# is never looked up through the search order. Must run before anything loads the loader.
try {
    [Microsoft.Web.WebView2.Core.CoreWebView2Environment]::SetLoaderDllFolderPath($loaderDir)
} catch {
    Write-HostLog ('SetLoaderDllFolderPath failed: ' + $_.Exception.Message)
    [void](Show-HybridBox ('The WebView2 loader folder could not be set: ' + $_.Exception.Message))
    exit 1
}

$runtimeVersion = $null
$runtimeError = 'no version string returned'
try {
    $runtimeVersion = [Microsoft.Web.WebView2.Core.CoreWebView2Environment]::GetAvailableBrowserVersionString([NullString]::Value)
} catch {
    $ex = $_.Exception
    if ($ex.InnerException) { $ex = $ex.InnerException }
    $runtimeError = $ex.GetType().Name + ': ' + $ex.Message
}
if (-not $runtimeVersion) {
    Show-HybridRuntimeMissing -Detail $runtimeError
    exit 0
}
Write-HostLog ('WebView2 Runtime ' + $runtimeVersion)

# --- 5. Engine module (verification hints run through its scope) -------------------------
# Category and CVSS per finding run in a background runspace that imports the module itself
# (HybridScan.ps1, background enrichment), never on this thread.
try {
    Import-Module $script:Layout.Module -Force -ErrorAction Stop
    $script:EngineModule = @(Get-Module TCPK)[0]
} catch {
    Write-HostLog ('importing the TCPK module failed: ' + $_.Exception.Message)
    [void](Show-HybridBox ('The TCPK module could not be loaded: ' + $_.Exception.Message))
    exit 1
}

# --- 6. Bridge context --------------------------------------------------------------------
$script:Handlers = Get-HybridHandlerTable
$script:Ctx = New-HybridContext -Root $script:Root -Module $script:EngineModule -EnrichModulePath $script:Layout.Module
$script:MsgQueue = New-Object System.Collections.Queue
$script:DrainPending = $false
$script:Draining = $false
$script:InTick = $false
$script:TickErrors = 0
$script:ForceExit = $false
$script:InitFailure = $null

function Send-HybridToPage {
    param($Object)
    try {
        if ($null -eq $script:WebView -or $script:WebView.IsDisposed) { return }
        $core = $script:WebView.CoreWebView2
        if ($null -eq $core) { return }
        $core.PostWebMessageAsJson((ConvertTo-HybridJson $Object))
    } catch {
        Write-HostLog ('posting to the page failed: ' + $_.Exception.Message)
    }
}

function Show-HybridPickDialog {
    param([string]$Kind)
    if ($Kind -ceq 'folder') {
        $d = New-Object System.Windows.Forms.FolderBrowserDialog
        try {
            $d.Description = 'Choose the application folder to audit'
            $d.ShowNewFolderButton = $false
            if ($d.ShowDialog($script:Form) -eq [System.Windows.Forms.DialogResult]::OK -and $d.SelectedPath) { return [string]$d.SelectedPath }
            return $null
        } finally { $d.Dispose() }
    }
    $o = New-Object System.Windows.Forms.OpenFileDialog
    try {
        $o.Title = 'Choose the application file or package to audit'
        $o.Filter = 'Applications and packages (*.exe;*.dll;*.msi;*.msix;*.appx;*.msixbundle;*.zip)|*.exe;*.dll;*.msi;*.msix;*.appx;*.msixbundle;*.zip|All files (*.*)|*.*'
        $o.CheckFileExists = $true
        $o.Multiselect = $false
        $o.RestoreDirectory = $true
        if ($o.ShowDialog($script:Form) -eq [System.Windows.Forms.DialogResult]::OK -and $o.FileName) { return [string]$o.FileName }
        return $null
    } finally { $o.Dispose() }
}

function Show-HybridSaveDialog {
    param([string]$Dir, [string]$Name, [string]$Format)
    $ext = [IO.Path]::GetExtension($Name)
    $d = New-Object System.Windows.Forms.SaveFileDialog
    try {
        $d.Title = 'Export report'
        $d.InitialDirectory = $Dir
        $d.FileName = $Name
        $d.Filter = ('{0} (*{1})|*{1}|All files (*.*)|*.*' -f $Format, $ext)
        $d.DefaultExt = $ext.TrimStart('.')
        $d.AddExtension = $true
        $d.OverwritePrompt = $true
        $d.RestoreDirectory = $true
        if ($d.ShowDialog($script:Form) -eq [System.Windows.Forms.DialogResult]::OK -and $d.FileName) { return [string]$d.FileName }
        return $null
    } finally { $d.Dispose() }
}

# Explorer by absolute path, the folder as one quoted argument (Start-Process joins the
# argument list with spaces and does not quote).
function Open-HybridFolder {
    param([Parameter(Mandatory)][string]$Dir)
    $full = [IO.Path]::GetFullPath($Dir).TrimEnd('\', '/')
    if ($full.IndexOf('"') -ge 0) { throw 'the folder path contains a quote' }
    if (-not [IO.Directory]::Exists($full)) { throw 'the output folder was not found' }
    $explorer = [IO.Path]::Combine($env:SystemRoot, 'explorer.exe')
    Start-Process -FilePath $explorer -ArgumentList @('"' + $full + '"') -ErrorAction Stop
}

$script:Ctx['PickPath'] = { param($kind) Show-HybridPickDialog -Kind $kind }
$script:Ctx['SaveFile'] = { param($dir, $name, $format) Show-HybridSaveDialog -Dir $dir -Name $name -Format $format }
$script:Ctx['OpenFolder'] = { param($dir) Open-HybridFolder -Dir $dir }
$script:Ctx['Post'] = { param($ev) Send-HybridToPage $ev }
$script:Ctx['OnScanStarted'] = { param($scan) Write-HostLog ('scan started: ' + $scan.Run); $script:Timer.Start() }
# The same timer polls the enrichment runspace; Invoke-HybridTick keeps it going until done.
$script:Ctx['OnEnrichStarted'] = { param($job) $script:Timer.Start() }
$script:Ctx['Log'] = { param($line) Write-HostLog $line }

# Web messages are handled outside the WebView2 event (BeginInvoke): pickTarget and
# exportReport open modal dialogs, and WebView2 does not support a nested message loop
# inside its own event handlers. The queue keeps the order; Draining keeps one drain loop.
function Invoke-HybridDrain {
    $script:DrainPending = $false
    if ($script:Draining) { return }
    $script:Draining = $true
    try {
        while ($script:MsgQueue.Count -gt 0) {
            $m = $script:MsgQueue.Dequeue()
            try {
                $reply = Invoke-HybridMessage -Json $m.Json -Source $m.Source -Handlers $script:Handlers -Log { param($line) Write-HostLog $line } -Context $script:Ctx -LogTraffic:$script:DevMode
                if ($null -ne $reply) { Send-HybridToPage $reply }
            } catch {
                Write-HostLog ('bridge failure: ' + $_.Exception.Message)
            }
        }
    } finally {
        $script:Draining = $false
    }
}
$script:DrainAction = [System.Action]{ try { Invoke-HybridDrain } catch { Write-HostLog ('drain failed: ' + $_.Exception.Message) } }

function Invoke-HybridGuardNavigation {
    param($NavArgs, [string]$Kind)
    try {
        $uri = ''
        try { $uri = [string]$NavArgs.Uri } catch { }
        if (-not (Test-HybridAllowedUri $uri)) {
            $NavArgs.Cancel = $true
            Write-HostLog ("blocked $Kind to " + $uri)
        }
    } catch {
        Write-HostLog ("navigation guard failed: " + $_.Exception.Message)
        try { $NavArgs.Cancel = $true } catch { }
    }
}

function Set-HybridCoreSetting {
    param($Settings, [string]$Name, $Value)
    try {
        if ($Settings.PSObject.Properties[$Name]) { $Settings.$Name = $Value }
        else { Write-HostLog ("setting not available: $Name") }
    } catch {
        Write-HostLog ("could not set ${Name}: " + $_.Exception.Message)
    }
}

function Initialize-HybridCore {
    $core = $script:WebView.CoreWebView2
    $s = $core.Settings
    Set-HybridCoreSetting $s 'AreDevToolsEnabled' $script:DevMode
    Set-HybridCoreSetting $s 'AreDefaultContextMenusEnabled' $script:DevMode
    Set-HybridCoreSetting $s 'AreHostObjectsAllowed' $false
    Set-HybridCoreSetting $s 'IsWebMessageEnabled' $true
    Set-HybridCoreSetting $s 'AreBrowserAcceleratorKeysEnabled' $script:DevMode
    Set-HybridCoreSetting $s 'IsStatusBarEnabled' $false
    Set-HybridCoreSetting $s 'IsPasswordAutosaveEnabled' $false
    Set-HybridCoreSetting $s 'IsGeneralAutofillEnabled' $false
    Set-HybridCoreSetting $s 'AreDefaultScriptDialogsEnabled' $false

    $core.SetVirtualHostNameToFolderMapping('tcpk.local', $script:Layout.WebDir, [Microsoft.Web.WebView2.Core.CoreWebView2HostResourceAccessKind]::Deny)

    $core.add_NavigationStarting({ param($s, $e) Invoke-HybridGuardNavigation $e 'navigation' })
    $core.add_FrameNavigationStarting({ param($s, $e) Invoke-HybridGuardNavigation $e 'frame navigation' })
    $core.add_NewWindowRequested({
        param($s, $e)
        try { $e.Handled = $true; Write-HostLog ('blocked new window: ' + [string]$e.Uri) } catch { Write-HostLog ('new-window guard failed: ' + $_.Exception.Message) }
    })
    $core.add_DownloadStarting({
        param($s, $e)
        try { $e.Cancel = $true; $e.Handled = $true; Write-HostLog 'blocked a download' } catch { Write-HostLog ('download guard failed: ' + $_.Exception.Message) }
    })
    $core.add_PermissionRequested({
        param($s, $e)
        try { $e.State = [Microsoft.Web.WebView2.Core.CoreWebView2PermissionState]::Deny; Write-HostLog ('denied permission: ' + [string]$e.PermissionKind) } catch { Write-HostLog ('permission guard failed: ' + $_.Exception.Message) }
    })
    $core.add_LaunchingExternalUriScheme({
        param($s, $e)
        try { $e.Cancel = $true; Write-HostLog ('blocked external scheme: ' + [string]$e.Uri) } catch { Write-HostLog ('scheme guard failed: ' + $_.Exception.Message) }
    })
    $core.add_ProcessFailed({
        param($s, $e)
        try {
            $kind = [string]$e.ProcessFailedKind
            Write-HostLog ('browser process failed: ' + $kind)
            if ($kind -eq 'RenderProcessExited' -or $kind -eq 'BrowserProcessExited') {
                $script:FailKind = $kind
                [void]$script:Form.BeginInvoke($script:RecoverAction)
            }
        } catch { }
    })

    # Every request that is not under https://tcpk.local/ gets a 403 from the host. The CSP
    # in index.html already forbids remote loads; this is the second fence.
    try {
        $core.AddWebResourceRequestedFilter('*', [Microsoft.Web.WebView2.Core.CoreWebView2WebResourceContext]::All)
        $core.add_WebResourceRequested({
            param($s, $e)
            try {
                $uri = [string]$e.Request.Uri
                if (-not (Test-HybridAllowedUri $uri)) {
                    $e.Response = $script:WebView.CoreWebView2.Environment.CreateWebResourceResponse($null, 403, 'Forbidden', 'Content-Type: text/plain')
                    Write-HostLog ('blocked request: ' + $uri)
                }
            } catch { Write-HostLog ('request guard failed: ' + $_.Exception.Message) }
        })
    } catch {
        Write-HostLog ('web resource filter not installed: ' + $_.Exception.Message)
    }

    $core.add_WebMessageReceived({
        param($s, $e)
        try {
            $src = ''
            $json = $null
            try { $src = [string]$e.Source } catch { }
            try { $json = [string]$e.WebMessageAsJson } catch { $json = $null }
            if ($script:MsgQueue.Count -ge 200) { Write-HostLog 'message queue full, message dropped'; return }
            $script:MsgQueue.Enqueue([pscustomobject]@{ Source = $src; Json = $json })
            if (-not $script:DrainPending) {
                $script:DrainPending = $true
                [void]$script:Form.BeginInvoke($script:DrainAction)
            }
        } catch {
            Write-HostLog ('web message failed: ' + $_.Exception.Message)
        }
    })

    $core.Navigate('https://tcpk.local/index.html')
    Write-HostLog 'page loading'
}

function Invoke-HybridInitFailure {
    $m = Get-HybridSafeText $script:InitFailure 400
    $text = "WebView2 could not start: $m`r`n`r`nIf the WebView2 Runtime is missing or damaged, install it from:`r`n$($script:RuntimeUrl)`r`n`r`nOpen the classic TCPK GUI instead?"
    $ans = Show-HybridBox $text 'YesNo' 'Warning'
    if ($ans -eq [System.Windows.Forms.DialogResult]::Yes) { Start-HybridClassicGui }
    try { $script:Form.Close() } catch { }
}
$script:InitFailureAction = [System.Action]{ try { Invoke-HybridInitFailure } catch { Write-HostLog ('init failure handler failed: ' + $_.Exception.Message) } }

# Reloads the page after a browser crash. The scan runs in its own process and continues.
$script:Recoveries = New-Object System.Collections.Generic.List[datetime]
function Restore-HybridPage {
    if ($script:Form.IsDisposed) { return }
    $now = Get-Date
    [void]$script:Recoveries.RemoveAll([Predicate[datetime]]{ param($t) ($now - $t).TotalMinutes -gt 5 })
    if ($script:Recoveries.Count -ge 3) {
        [void](Show-HybridBox ('The page keeps crashing. Close the window and start it again.' + "`r`n`r`nDetails: " + $script:LogPath))
        return
    }
    $script:Recoveries.Add($now)
    $script:MsgQueue.Clear()
    if ($script:FailKind -eq 'BrowserProcessExited') {
        $old = $script:WebView
        $script:Form.Controls.Remove($old)
        try { $old.Dispose() } catch { }
        Add-HybridWebView
        [void]$script:WebView.EnsureCoreWebView2Async($null)
    } else {
        $script:WebView.CoreWebView2.Reload()
    }
    Write-HostLog 'page restored'
}
$script:RecoverAction = [System.Action]{ try { Restore-HybridPage } catch { Write-HostLog ('restoring the page failed: ' + $_.Exception.Message) } }

# --- 7. Window ----------------------------------------------------------------------------
$script:Form = New-Object System.Windows.Forms.Form
$script:Form.Text = $script:HybridTitle
$script:Form.Size = New-Object System.Drawing.Size(1400, 900)
$script:Form.MinimumSize = New-Object System.Drawing.Size(900, 600)
$script:Form.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
$script:Form.BackColor = [System.Drawing.Color]::FromArgb(37, 37, 38)
$iconPath = [IO.Path]::Combine($script:Root, 'assets', 'tcpk.ico')
if ([IO.File]::Exists($iconPath)) {
    try { $script:Form.Icon = New-Object System.Drawing.Icon($iconPath) } catch { Write-HostLog ('icon not loaded: ' + $_.Exception.Message) }
}

function Add-HybridWebView {
$script:WebView = New-Object Microsoft.Web.WebView2.WinForms.WebView2
$props = New-Object Microsoft.Web.WebView2.WinForms.CoreWebView2CreationProperties
$props.UserDataFolder = $script:Layout.DataDir
$props.AdditionalBrowserArguments = '--disable-background-networking --disable-component-update --disable-domain-reliability --no-pings --disable-sync --disable-features=msSmartScreenProtection,AutofillServerCommunication'
$script:WebView.CreationProperties = $props
$script:WebView.Dock = [System.Windows.Forms.DockStyle]::Fill
$script:WebView.AllowExternalDrop = $true  # app.js cancels default drops and accepts files only in local file views.
if ($script:WebView.PSObject.Properties['DefaultBackgroundColor']) {
    try { $script:WebView.DefaultBackgroundColor = [System.Drawing.Color]::FromArgb(37, 37, 38) } catch { }
}
$script:Form.Controls.Add($script:WebView)

$script:WebView.add_CoreWebView2InitializationCompleted({
    param($s, $e)
    try {
        if (-not $e.IsSuccess) {
            $m = 'unknown error'
            if ($e.InitializationException) { $m = $e.InitializationException.Message }
            $script:InitFailure = $m
            Write-HostLog ('WebView2 initialisation failed: ' + $m)
            [void]$script:Form.BeginInvoke($script:InitFailureAction)
            return
        }
        Initialize-HybridCore
    } catch {
        $script:InitFailure = $_.Exception.Message
        Write-HostLog ('WebView2 set-up failed: ' + $_.Exception.Message)
        try { [void]$script:Form.BeginInvoke($script:InitFailureAction) } catch { }
    }
})
}
Add-HybridWebView

# Polls the worker and the enrichment runspace on the UI thread. One tick never sleeps,
# waits or pumps messages.
$script:Timer = New-Object System.Windows.Forms.Timer
$script:Timer.Interval = 250
$script:Timer.add_Tick({
    if ($script:InTick) { return }
    $script:InTick = $true
    try {
        $keep = Invoke-HybridTick -Context $script:Ctx
        $script:TickErrors = 0
        if (-not $keep) { $script:Timer.Stop() }
    } catch {
        $script:TickErrors++
        if ($script:TickErrors -le 5) { Write-HostLog ('timer tick failed: ' + $_.Exception.Message) }
    } finally {
        $script:InTick = $false
    }
})

$script:Form.add_Shown({
    try {
        [void]$script:WebView.EnsureCoreWebView2Async($null)
    } catch {
        $script:InitFailure = $_.Exception.Message
        Write-HostLog ('EnsureCoreWebView2Async failed: ' + $_.Exception.Message)
        try { [void]$script:Form.BeginInvoke($script:InitFailureAction) } catch { }
    }
})

$script:Form.add_FormClosing({
    param($s, $e)
    try {
        if (Test-HybridScanActive $script:Ctx.Scan) {
            $ans = Show-HybridBox 'A scan is running. Cancel it and close the window?' 'YesNo' 'Question'
            if ($ans -ne [System.Windows.Forms.DialogResult]::Yes) { $e.Cancel = $true; return }
        }
        $script:Timer.Stop()
        $script:ForceExit = Close-HybridContext -Context $script:Ctx
        Write-HostLog 'closing'
    } catch {
        Write-HostLog ('closing failed: ' + $_.Exception.Message)
    }
})

$script:Form.add_FormClosed({
    try { $script:Timer.Dispose() } catch { }
    try { $script:WebView.Dispose() } catch { }
})

try {
    [System.Windows.Forms.Application]::Run($script:Form)
} catch {
    Write-HostLog ('message loop ended with an error: ' + $_.Exception.Message)
    [void](Show-HybridBox ('The hybrid GUI stopped: ' + $_.Exception.Message))
}

# A job whose worker was killed may not have noticed yet, or an enrichment runspace is still
# stopping; waiting for either here could keep a hidden process alive, so end it instead.
if ($script:ForceExit) { [Environment]::Exit(0) }
exit 0
