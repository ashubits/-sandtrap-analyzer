@echo off
setlocal enabledelayedexpansion

title Dynamic Agent - Automated Sample Detonation Runner

echo ==============================================================================
echo            DYNAMIC AGENT AUTOMATED SAMPLE DETONATION RUNNER
echo ==============================================================================
echo.

cd /d "%~dp0"

:: 1. Verify Python Installation
set "PY="
where python >nul 2>&1 && set "PY=python"
if "!PY!"=="" (
    where py >nul 2>&1 && set "PY=py"
)
if "!PY!"=="" (
    echo [ERROR] Python not found in system PATH!
    echo Please install Python 3.8 or newer or run setup.bat.
    pause
    exit /b 1
)

:: 2. Activate Virtual Environment if valid
if exist "venv\Scripts\activate.bat" (
    venv\Scripts\python.exe -c "import sys" >nul 2>&1
    if !ERRORLEVEL! EQU 0 (
        call venv\Scripts\activate.bat
        set "PY=python"
    )
)

:: 3. Ensure Dynamic Agent Server is Running
echo [*] Checking Dynamic Agent server status (http://127.0.0.1:8000/status)...
!PY! -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/status', timeout=2)" >nul 2>&1
if !ERRORLEVEL! NEQ 0 (
    echo [*] Dynamic Agent server is not running. Starting daemon in background...
    start "Dynamic Agent Server" /min !PY! agent.py --host 127.0.0.1 --port 8000
    ping 127.0.0.1 -n 4 >nul
    echo [+] Dynamic Agent server started.
) else (
    echo [+] Dynamic Agent server is active and running.
)
echo.

:: 4. Run Detonator with optional argument or auto-scan all samples in .\samples
if not "%~1"=="" (
    echo [*] Target sample provided: %~1
    !PY! detonator.py "%~1"
) else (
    !PY! detonator.py
)

echo.
echo ==============================================================================
echo [+] Detonation complete! Reports and API logs saved in .\samples and .\logs
echo ==============================================================================
echo [*] Opening Cuckoo-style Analysis Dashboard on screen...
!PY! -m webbrowser -t "http://127.0.0.1:8000/dashboard" >nul 2>&1 || start "" "http://127.0.0.1:8000/dashboard"
echo.
pause
