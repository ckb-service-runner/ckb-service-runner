@echo off
rem CSR installer for Windows (beta): double-click this file in the unpacked zip.
rem It asks for Administrator rights and runs install.ps1 from this folder.
rem For options (-Rpc, -CkbDir, -NoRanking, -NoBrowser) run install.ps1 in an Administrator PowerShell instead.
set "CSR_POWERSHELL=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
"%SystemRoot%\System32\fltmc.exe" >nul 2>&1
if errorlevel 1 (
  set "CSR_SELF=%~f0"
  "%CSR_POWERSHELL%" -NoProfile -Command "Start-Process -FilePath $env:CSR_SELF -Verb RunAs"
  exit /b
)
rem the elevated shell must not work in the (user-writable) unpacked folder
cd /d "%SystemRoot%\System32"
"%CSR_POWERSHELL%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1"
echo.
pause
