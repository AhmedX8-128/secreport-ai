@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    where py >nul 2>&1
    if errorlevel 1 (
        python -m venv .venv
    ) else (
        py -3.12 -m venv .venv
    )
    if errorlevel 1 goto fail
)
if not exist ".venv\setup.ok" (
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 goto fail
    echo ready>".venv\setup.ok"
)
if not exist ".env" copy /Y ".env.example" ".env" >nul
".venv\Scripts\python.exe" setup_v2.py
if errorlevel 1 goto fail
echo Open http://127.0.0.1:5055 and keep this window open.
echo To enable Gemini, set GEMINI_API_KEY in .env and restart.
".venv\Scripts\python.exe" app.py
if errorlevel 1 goto fail
exit /b 0
:fail
echo Check Python 3.12, the install log and port 5055.
pause
exit /b 1
