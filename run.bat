@echo off
title Archive System (Flask + SQL Server / SQLite)
cd /d "%~dp0"

echo ================================================================
echo     Electronic Archive System - Hatif Libya (SQL Server/SQLite)
echo ================================================================
echo.
echo  Default admin account:
echo     Username: admin
echo     Password: 111
echo.
echo  Archive employee account:
echo     Username: (see users page)
echo     Password: 1234
echo.
echo ================================================================
echo  SQL Server config file: db_config.json
echo  Keep this window open while you use the system.
echo ================================================================
echo.

set "PYCMD="
if exist "%~dp0venv\Scripts\python.exe" (
    set "PYCMD=%~dp0venv\Scripts\python.exe"
) else (
    python --version >nul 2>&1
    if not errorlevel 1 set "PYCMD=python"
)
if not defined PYCMD (
    py -3 --version >nul 2>&1
    if not errorlevel 1 set "PYCMD=py -3"
)
if not defined PYCMD goto nopython

"%PYCMD%" -c "import pyodbc" >nul 2>&1
if errorlevel 1 (
    echo Installing required packages from requirements.txt...
    "%PYCMD%" -m pip install -r requirements.txt
)

echo Starting server at: http://127.0.0.1:5000
start "" cmd /c "ping -n 3 127.0.0.1 >nul & start http://127.0.0.1:5000/login"
"%PYCMD%" app.py

echo.
echo [ERROR] The server stopped.
pause
exit /b

:nopython
echo.
echo [ERROR] Python is not installed or not in PATH.
pause
exit /b
