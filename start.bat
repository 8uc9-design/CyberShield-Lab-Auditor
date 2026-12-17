@echo off
title CyberShield Lab & Auditor
cd /d "%~dp0"
echo ====================================================================
echo   CyberShield Lab ^& Auditor - Offline SOC Sandbox ^& System Auditor
echo   Created by: Mohammed
echo ====================================================================
echo.

where py >nul 2>nul
if %errorlevel%==0 (
    echo [INFO] Starting CyberShield server using Python Launcher (py)...
    py server.py
    goto :end
)

where python >nul 2>nul
if %errorlevel%==0 (
    echo [INFO] Starting CyberShield server using python...
    python server.py
    goto :end
)

echo [ERROR] Python 3 was not found on this machine.
echo Please install Python 3.10+ from https://www.python.org/downloads/
pause

:end
