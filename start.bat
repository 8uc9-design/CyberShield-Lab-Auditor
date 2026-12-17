@echo off
setlocal
chcp 65001 >nul
title CyberShield Lab ^& Auditor
cd /d "%~dp0"
echo ====================================================================
echo   CyberShield Lab ^& Auditor v3.1 - Offline SOC Lab ^& System Auditor
echo   CyberShield Lab ^& Auditor - Open-Source Edition
echo   Created by: Mohammed
echo ====================================================================
echo.

set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY (
    where python >nul 2>nul && set "PY=python"
)
if not defined PY (
    echo [ERROR] Python 3 was not found on this machine.
    echo         Install Python 3.10 or newer from https://www.python.org/downloads/
    echo         and tick "Add python.exe to PATH" during setup.
    pause
    exit /b 1
)

%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
if errorlevel 1 (
    echo [ERROR] CyberShield needs Python 3.10 or newer. Found:
    %PY% --version
    pause
    exit /b 1
)

echo [INFO] Starting CyberShield on http://127.0.0.1:8765  (press Ctrl+C to stop)
echo.
%PY% server.py %*
if errorlevel 1 pause
endlocal
