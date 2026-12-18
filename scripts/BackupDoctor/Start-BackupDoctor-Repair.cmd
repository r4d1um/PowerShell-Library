@echo off
rem SPDX-License-Identifier: MIT
net session >nul 2>&1
if errorlevel 1 goto elevate
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Invoke-BackupDoctor.ps1" -Repair %*
echo.
pause
goto :eof
:elevate
powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
