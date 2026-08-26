@echo off
setlocal enabledelayedexpansion

title Dynamic Agent Standalone Detonator

cd /d "%~dp0"

echo ==============================================================================
echo                      DYNAMIC AGENT SAMPLE DETONATOR
echo ==============================================================================
echo.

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

if exist "venv\Scripts\activate.bat" (
    venv\Scripts\python.exe -c "import sys" >nul 2>&1
    if !ERRORLEVEL! EQU 0 (
        call venv\Scripts\activate.bat
        set "PY=python"
    )
)

set "SAMPLE_NAME=%~1"
if "%SAMPLE_NAME%"=="" (
    set "SAMPLE_NAME=MultiDropSample.exe"
)

echo [*] Target sample: %SAMPLE_NAME%
echo.

!PY! detonator.py "%SAMPLE_NAME%"
echo.
pause

