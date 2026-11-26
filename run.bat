@echo off
setlocal
cd /d "%~dp0"
title NetSentinel

REM --- 1. Find Python ---
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY (
    where python >nul 2>nul && set "PY=python"
)
if not defined PY (
    echo [ERROR] Python 3 was not found.
    echo Install Python 3.10 or newer from https://www.python.org/downloads/
    echo and tick "Add Python to PATH" during setup, then run this file again.
    pause
    exit /b 1
)

REM --- 2. Create virtual environment if missing ---
if not exist ".venv\Scripts\python.exe" (
    echo Creating virtual environment .venv ...
    %PY% -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Could not create the virtual environment.
        pause
        exit /b 1
    )
)

REM --- 3. Install requirements if needed ---
".venv\Scripts\python.exe" -c "import flask, scapy, sklearn" >nul 2>nul
if errorlevel 1 (
    echo Installing requirements ...
    ".venv\Scripts\python.exe" -m pip install --upgrade pip
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 (
        echo [ERROR] pip install failed. Check your internet connection and see README troubleshooting.
        pause
        exit /b 1
    )
)

REM --- 4. Start the app ---
echo.
echo NetSentinel is starting. Open http://127.0.0.1:5000 in your browser.
echo Press Ctrl+C in this window to stop it.
echo.
".venv\Scripts\python.exe" app.py
if errorlevel 1 (
    echo.
    echo [ERROR] NetSentinel stopped with an error. If port 5000 is busy, close the other program
    echo or change PORT in config.py.
)
pause
endlocal
