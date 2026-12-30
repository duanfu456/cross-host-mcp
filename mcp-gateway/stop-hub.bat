@echo off
rem stop-hub.bat - stop the background hub started by start_hub.pyw (reads hub.pid)
rem pure ASCII: double-click friendly on any codepage
setlocal
cd /d "%~dp0"

if not exist hub.pid (
    echo [!] hub.pid not found in %cd% - hub not started by start_hub.pyw?
    pause
    exit /b 1
)

set /p PID=<hub.pid
echo [i] stopping hub PID %PID% ...
taskkill /PID %PID% /T /F >nul 2>nul
if %errorlevel%==0 (
    echo [OK] hub stopped.
    del hub.pid >nul 2>nul
) else (
    echo [!] taskkill failed for PID %PID% ^(not running or access denied^).
    del hub.pid >nul 2>nul
)
pause
