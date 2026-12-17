@echo off
setlocal
set "FW_GCC="
for /f "usebackq delims=" %%G in (`powershell.exe -NoProfile -Command "(Get-Command gcc -ErrorAction SilentlyContinue).Source"`) do set "FW_GCC=%%G"
if not defined FW_GCC if exist "C:\msys64\mingw64\bin\gcc.exe" set "FW_GCC=C:\msys64\mingw64\bin\gcc.exe"
if not defined FW_GCC (
  echo ERROR: MinGW gcc was not found. 1>&2
  exit /b 1
)
rem UW_BIN overrides the output folder (e.g. while bin\usbpcap_worker.exe is running)
if not defined UW_BIN set "UW_BIN=%~dp0bin"
if not exist "%UW_BIN%" mkdir "%UW_BIN%"
set "SRC=%~dp0src"
"%FW_GCC%" -std=c11 -O2 -Wall -Wextra -Werror -municode ^
  -D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00 -D__USE_MINGW_ANSI_STDIO=1 ^
  -I"%SRC%" -I"%~dp0third_party\usbpcap" ^
  "%SRC%\main.c" "%SRC%\worker.c" "%SRC%\client.c" "%SRC%\capture.c" "%SRC%\devices.c" ^
  "%SRC%\pcapio.c" "%SRC%\pcapsum.c" "%SRC%\ring.c" "%SRC%\json.c" "%SRC%\util.c" ^
  -o "%UW_BIN%\usbpcap_worker.exe" -lsetupapi -ladvapi32 -lshell32
if errorlevel 1 exit /b %ERRORLEVEL%
echo Built: %UW_BIN%\usbpcap_worker.exe
"%FW_GCC%" -std=c11 -O2 -Wall -Wextra -Werror -municode ^
  -D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00 -D__USE_MINGW_ANSI_STDIO=1 ^
  -I"%SRC%" -I"%~dp0third_party\usbpcap" ^
  "%SRC%\mcp.c" "%SRC%\client.c" "%SRC%\pcapsum.c" "%SRC%\pcapio.c" "%SRC%\json.c" "%SRC%\util.c" ^
  -o "%UW_BIN%\usbpcap_mcp.exe" -ladvapi32 -lshell32
if errorlevel 1 exit /b %ERRORLEVEL%
echo Built: %UW_BIN%\usbpcap_mcp.exe
