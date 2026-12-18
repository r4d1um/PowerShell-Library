@echo off
rem SPDX-License-Identifier: MIT
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Invoke-BackupDoctor.ps1" %*
echo.
pause
