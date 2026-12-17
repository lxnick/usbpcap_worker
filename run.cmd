@echo off
setlocal
set "EXE=%~dp0bin\usbpcap_worker.exe"
if not exist "%EXE%" call "%~dp0build.cmd" 1>&2
if errorlevel 1 exit /b %ERRORLEVEL%
"%EXE%" %*
exit /b %ERRORLEVEL%
