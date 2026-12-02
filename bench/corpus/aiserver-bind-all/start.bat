@echo off
set OLLAMA_HOST=0.0.0.0
start "" "%~dp0bin\ollama.exe" serve
