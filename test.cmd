@echo off
setlocal
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0tests\smoke.ps1"
exit /b %ERRORLEVEL%
