@echo off
setlocal
set "FW_GCC="
for /f "usebackq delims=" %%G in (`powershell.exe -NoProfile -Command "(Get-Command gcc -ErrorAction SilentlyContinue).Source"`) do set "FW_GCC=%%G"
if not defined FW_GCC if exist "C:\msys64\mingw64\bin\gcc.exe" set "FW_GCC=C:\msys64\mingw64\bin\gcc.exe"
if not defined FW_GCC (
  echo ERROR: MinGW gcc was not found. 1>&2
  exit /b 1
)
if not exist "%~dp0bin" mkdir "%~dp0bin"
set "SRC=%~dp0src"
"%FW_GCC%" -std=c11 -O2 -Wall -Wextra -Werror -municode ^
  -D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00 -D__USE_MINGW_ANSI_STDIO=1 ^
  -I"%SRC%" -I"%~dp0third_party\usbpcap" ^
  "%SRC%\main.c" "%SRC%\worker.c" "%SRC%\client.c" "%SRC%\capture.c" "%SRC%\devices.c" ^
  "%SRC%\pcapio.c" "%SRC%\ring.c" "%SRC%\json.c" "%SRC%\util.c" ^
  -o "%~dp0bin\usbpcap_worker.exe" -lsetupapi -ladvapi32 -lshell32
if errorlevel 1 exit /b %ERRORLEVEL%
echo Built: %~dp0bin\usbpcap_worker.exe
