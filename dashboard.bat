@echo off
setlocal enabledelayedexpansion

title Dynamic Agent - Cuckoo Sandbox Dashboard

cd /d "%~dp0"

echo ==============================================================================
echo                 DYNAMIC AGENT CUCKOO-STYLE DASHBOARD
echo ==============================================================================
echo.

:: 1. Detect Python Command
set "PY="
where python >nul 2>&1 && set "PY=python"
if "!PY!"=="" (
    where py >nul 2>&1 && set "PY=py"
)
if "!PY!"=="" (
    echo [ERROR] Python not found in system PATH.
    echo Please ensure Python 3.8 or newer is installed.
    pause
    exit /b 1
)

:: 2. Activate Virtual Environment if valid, else fall back to standalone libs
if exist "venv\Scripts\activate.bat" (
    venv\Scripts\python.exe -c "import sys" >nul 2>&1
    if !ERRORLEVEL! EQU 0 (
        call venv\Scripts\activate.bat
        set "PY=python"
    )
)

:: 3. Check if server is running; if not, launch it
!PY! -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/status', timeout=2)" >nul 2>&1
if !ERRORLEVEL! NEQ 0 (
    echo [*] Dynamic Agent server is not running. Starting standalone daemon...
    start "Dynamic Agent Server" /min !PY! agent.py --host 127.0.0.1 --port 8000
    ping 127.0.0.1 -n 3 >nul
)

echo [*] Opening Dashboard in browser: http://127.0.0.1:8000/dashboard
!PY! -m webbrowser -t "http://127.0.0.1:8000/dashboard" >nul 2>&1 || start "" "http://127.0.0.1:8000/dashboard"

