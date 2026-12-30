@echo off
rem start-agent.bat - start the agent (pyz first, then exe, fallback to python agent.py)
rem D-v4-3: zero-config passive adoption - no placeholder check (no hub_url field)
setlocal
cd /d "%~dp0"

if not exist config.json (
    echo [i] no config.json - starting with defaults (passive adoption mode).
    echo     Agent listens and waits; adopt it from the hub admin page.
)

if exist agent.pyz (
    echo [i] starting agent.pyz (zipapp) ...
    python agent.pyz
) else (
    if exist agent.exe (
        echo [i] agent.pyz not found, starting agent.exe ...
        agent.exe
    ) else (
        if exist agent.py (
            echo [i] neither agent.pyz nor agent.exe found, starting with python agent.py ...
            python agent.py
        ) else (
            echo [!] none of agent.pyz / agent.exe / agent.py found in %cd%
            pause
            exit /b 1
        )
    )
)
echo.
echo [i] agent exited.
pause
