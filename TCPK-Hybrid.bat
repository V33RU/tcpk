@echo off
:: TCPK Hybrid GUI launcher (preview). The classic GUI is TCPK.bat and is unchanged.
::   TCPK-Hybrid.bat          Windows PowerShell 5.1
::   TCPK-Hybrid.bat 7        PowerShell 7 from %ProgramFiles%\PowerShell\7\pwsh.exe
::   TCPK-Hybrid.bat -Dev     DevTools on F12 and bridge traffic in the log (also "7 -Dev")
:: PowerShell is started by absolute path, never looked up through PATH or the current folder.
:: Started from a 32-bit program, this cmd.exe runs under WOW64: System32 is redirected to
:: SysWOW64 and %ProgramFiles% is the x86 folder. The host needs 64-bit PowerShell (the
:: shipped WebView2 loader is x64), so use Sysnative and %ProgramW6432% in that case.
setlocal
set "SCRIPT=%~dp0GUI-Hybrid\Start-TcpkHybrid.ps1"
set "PSEXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if defined PROCESSOR_ARCHITEW6432 set "PSEXE=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
set "PF64=%ProgramFiles%"
if defined ProgramW6432 set "PF64=%ProgramW6432%"
set "DEVARG="
if /i "%~1"=="-Dev" set "DEVARG=-Dev"
if /i "%~2"=="-Dev" set "DEVARG=-Dev"
if "%~1"=="7" set "PSEXE=%PF64%\PowerShell\7\pwsh.exe"

if not exist "%SCRIPT%" goto noscript
if not exist "%PSEXE%" goto nops

"%PSEXE%" -NoLogo -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%SCRIPT%" %DEVARG%
exit /b %ERRORLEVEL%

:noscript
echo TCPK hybrid GUI script not found at: %SCRIPT%
echo Keep the whole TCPK folder together.
pause
exit /b 1

:nops
echo PowerShell was not found at: %PSEXE%
if "%~1"=="7" echo Install 64-bit PowerShell 7, or start TCPK-Hybrid.bat without the 7 to use Windows PowerShell 5.1.
pause
exit /b 1
