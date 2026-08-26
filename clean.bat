@echo off
setlocal enabledelayedexpansion

title Dynamic Agent - Clean Logs and Workspace

echo ==============================================================================
echo                 DYNAMIC AGENT CLEANUP UTILITY
echo ==============================================================================
echo.

cd /d "%~dp0"

echo [*] Starting cleanup process...
echo.

:: 1. Clean logs directory
echo [*] Cleaning .\logs folder...
if exist "logs" (
    del /f /q "logs\*.*" >nul 2>&1
    for /d %%p in (logs\*) do rmdir /s /q "%%p" >nul 2>&1
    echo [+] .\logs cleaned.
) else (
    mkdir logs
    echo [+] .\logs created.
)

:: 2. Clean samples directory (all files and folders)
echo [*] Cleaning .\samples folder...
if exist "samples" (
    del /f /q "samples\*.*" >nul 2>&1
    for /d %%p in (samples\*) do rmdir /s /q "%%p" >nul 2>&1
    echo [+] .\samples folder cleaned.
) else (
    mkdir samples
    echo [+] .\samples created.
)

:: 3. Clean workspace temporary files
echo [*] Cleaning .\workspace folder...
if exist "workspace" (
    del /f /q "workspace\*.*" >nul 2>&1
    for /d %%p in (workspace\*) do rmdir /s /q "%%p" >nul 2>&1
    echo [+] .\workspace cleaned.
) else (
    mkdir workspace
    echo [+] .\workspace created.
)

:: 4. Clean reports directory
echo [*] Cleaning .\reports folder...
if exist "reports" (
    del /f /q "reports\*.*" >nul 2>&1
    for /d %%p in (reports\*) do rmdir /s /q "%%p" >nul 2>&1
    echo [+] .\reports cleaned.
) else (
    mkdir reports
    echo [+] .\reports created.
)

:: 5. Clean Python bytecode cache
echo [*] Cleaning Python bytecode cache (__pycache__ and *.pyc)...
for /d /r . %%d in (__pycache__) do (
    if exist "%%d" rmdir /s /q "%%d" >nul 2>&1
)
del /s /f /q *.pyc >nul 2>&1
del /s /f /q *.pyo >nul 2>&1
echo [+] Python cache cleaned.

:: 6. Ensure required base directories exist
if not exist "logs" mkdir logs
if not exist "workspace" mkdir workspace
if not exist "samples" mkdir samples
if not exist "reports" mkdir reports

echo.
echo ==============================================================================
echo [+] CLEANUP COMPLETED SUCCESSFULLY!
echo.
echo All generated logs, analysis reports, temporary traces, and caches
echo have been cleaned. Base directories (logs, workspace, samples) are reset.
echo ==============================================================================
echo.
