@echo off
setlocal
start "TCPK Classic Lite" powershell.exe -NoLogo -NoProfile -STA -WindowStyle Hidden -ExecutionPolicy Bypass -File "%~dp0GUI-ClassicLite\Start.ps1"
