@echo off
setlocal enabledelayedexpansion

title Dynamic Agent Standalone Setup and Installer

echo ==============================================================================
echo              DYNAMIC AGENT STANDALONE SETUP AND INSTALLER
echo ==============================================================================
echo.

:: Navigate to script directory
cd /d "%~dp0"

:: 1. Verify Python Installation
echo [*] Checking Python installation...
python --version >nul 2>&1
if !ERRORLEVEL! NEQ 0 (
    py --version >nul 2>&1
    if !ERRORLEVEL! NEQ 0 (
        echo [ERROR] Python is not found in your PATH!
        echo Please install Python 3.8 or newer and check "Add Python to PATH".
        echo Download Python from: https://www.python.org/downloads/
        echo.
        pause
        exit /b 1
    ) else (
        set "PYTHON_CMD=py"
    )
) else (
    set "PYTHON_CMD=python"
)

for /f "tokens=*" %%i in ('%PYTHON_CMD% --version 2^>^&1') do set "PY_VERSION=%%i"
echo [+] Found: !PY_VERSION!
echo.

:: 2. Ensure Required Project Directories Exist
echo [*] Checking project directories...
if not exist "libs" mkdir libs
if not exist "wheels" mkdir wheels
if not exist "logs" mkdir logs
if not exist "workspace" mkdir workspace
if not exist "samples" mkdir samples
echo [+] Project directories - libs, wheels, logs, workspace, samples - are ready.
echo.

:: 3. Create or Validate Virtual Environment
set "RECREATE_VENV=0"
if exist "venv\Scripts\activate.bat" (
    venv\Scripts\python.exe -c "import sys" >nul 2>&1
    if !ERRORLEVEL! NEQ 0 (
        echo [!] Detected virtual environment from another machine or path. Re-creating...
        rmdir /s /q venv >nul 2>&1
        set "RECREATE_VENV=1"
    ) else (
        echo [+] Virtual environment already exists and is healthy at .\venv.
    )
) else (
    set "RECREATE_VENV=1"
)

if "!RECREATE_VENV!"=="1" (
    echo [*] Creating virtual environment in .\venv...
    %PYTHON_CMD% -m venv venv
    if !ERRORLEVEL! NEQ 0 (
        echo [ERROR] Failed to create Python virtual environment.
        pause
        exit /b 1
    )
    echo [+] Virtual environment created successfully.
)
echo.

:: 4. Activate Virtual Environment
echo [*] Activating virtual environment...
call venv\Scripts\activate.bat
if !ERRORLEVEL! NEQ 0 (
    echo [ERROR] Failed to activate virtual environment.
    pause
    exit /b 1
)
echo [+] Virtual environment activated.
echo.

:: 5. Clean up stale lock files if any
if exist "venv\Scripts\*.deleteme" del /f /q "venv\Scripts\*.deleteme" >nul 2>&1

:: 5b. Configure Windows Defender Exclusion for the Sandbox Analyzer Engine
:: capemon.dll (bundled in analyzer.zip) performs legitimate API hooking/DLL
:: injection for dynamic malware analysis. Real-time AV heuristics reliably
:: flag that shape of tooling and quarantine it on extraction, which silently
:: breaks real hooking. This exclusion is required on any machine used as a
:: disposable analysis sandbox for this project. Adding a process exclusion
:: requires Administrator privileges.
echo [*] Configuring Windows Defender exclusion for the sandbox analyzer engine...
net session >nul 2>&1
if !ERRORLEVEL! EQU 0 (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0configure_defender_exclusion.ps1" -TargetPath "%~dp0venv\Scripts\python.exe"
) else (
    echo [ WARNING ^^! ] setup.bat is not running as Administrator, so the Windows Defender
    echo     exclusion could not be added automatically. Real capemon.dll API hooking
    echo     WILL be blocked ^(quarantined^) without it. Re-run this setup.bat as
    echo     Administrator, or manually run:
    echo       configure_defender_exclusion.ps1 -TargetPath "%~dp0venv\Scripts\python.exe"
    echo     from an elevated PowerShell.
)
echo.

:: 6. Install Dependencies (Offline from local wheels / libs)
if exist "requirements.txt" (
    if exist "wheels\*.whl" (
        echo [*] Installing dependencies offline from local wheels folder...
        python -m pip install -r requirements.txt --no-index --find-links=./wheels
    ) else (
        echo [*] Installing dependencies from requirements.txt...
        python -m pip install -r requirements.txt
    )
    
    if !ERRORLEVEL! NEQ 0 (
        echo.
        echo [WARNING] Pip install had a notice. Standalone libs folder is embedded in project.
    ) else (
        echo [+] All dependencies installed successfully.
    )
) else (
    echo [!] No requirements.txt found. Skipping pip install.
)
echo.

:: 7. Populate Standalone Embedded Libs Directory
if exist "wheels\*.whl" (
    echo [*] Syncing standalone embedded libraries in .\libs...
    python -m pip install --target=./libs -r requirements.txt --no-index --find-links=./wheels --quiet >nul 2>&1
    echo [+] Standalone libraries synced into .\libs.
)
echo.

:: 8. Verify Core Agent & Standalone Dependencies Integrity
echo [*] Verifying Dynamic Agent core modules and standalone libraries...
python -c "import config, server, detonator, agent, requests, psutil; print('[+] All core and standalone modules verified: OK!')"
if !ERRORLEVEL! NEQ 0 (
    echo [ERROR] Agent module verification failed.
    pause
    exit /b 1
)
echo.

:: 9. Completion Summary
echo ==============================================================================
echo                     STANDALONE SETUP COMPLETED!
echo ==============================================================================
echo.
echo All Python dependencies and wheels are bundled inside the project folder:
echo   - .\libs    : Embedded standalone Python libraries
echo   - .\wheels  : Offline dependency wheels (.whl)
echo.
echo To start the Dynamic Agent daemon:
echo   1. Activate environment:   call venv\Scripts\activate
echo   2. Run Agent:              python agent.py --host 0.0.0.0 --port 8000
echo.
echo Or run standalone directly without venv:
echo   python agent.py --host 0.0.0.0 --port 8000
echo.
echo To run sample detonation:
echo   python detonator.py MultiDropSample.exe
echo.
echo ==============================================================================
pause
