@echo off
rem CSR uninstaller for Windows (beta): double-click this file. It asks for Administrator rights and runs
rem uninstall.ps1 from this folder. Data (configs, runner keys, logs) is kept; to delete it as well, run
rem   uninstall.cmd -RemoveData
rem from a command prompt (you must type DELETE to confirm).
set "CSR_ARG="
set "CSR_POWERSHELL=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if /i "%~1"=="-RemoveData" set "CSR_ARG=-RemoveData"
"%SystemRoot%\System32\fltmc.exe" >nul 2>&1
if errorlevel 1 (
  set "CSR_SELF=%~f0"
  "%CSR_POWERSHELL%" -NoProfile -Command "if ($env:CSR_ARG) { Start-Process -FilePath $env:CSR_SELF -ArgumentList $env:CSR_ARG -Verb RunAs } else { Start-Process -FilePath $env:CSR_SELF -Verb RunAs }"
  exit /b
)
set "CSR_PS=%~dp0uninstall.ps1"
rem leave this folder first: the uninstaller deletes C:\Program Files\csr, where this file may live. Go to a folder
rem that only administrators can write (never TEMP), and start PowerShell by its full path.
cd /d "%SystemRoot%\System32"
"%CSR_POWERSHELL%" -NoProfile -ExecutionPolicy Bypass -File "%CSR_PS%" %CSR_ARG% & echo. & pause & exit /b
