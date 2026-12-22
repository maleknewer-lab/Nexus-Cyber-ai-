@echo off
rem Double-click to start the web UI. The first start creates .venv and installs
rem the requirements; later starts skip that until requirements.txt changes.
setlocal
cd /d "%~dp0"

fc /b requirements.txt ".venv\installed-requirements.txt" >nul 2>nul && goto run

where py >nul 2>nul && (set "PY=py -3") || (set "PY=python")
echo Installing requirements, this can take a few minutes...
%PY% -m venv .venv || goto fail
".venv\Scripts\python.exe" -m pip install -r requirements.txt || goto fail
copy /y requirements.txt ".venv\installed-requirements.txt" >nul

:run
".venv\Scripts\python.exe" nexus_web.py %*
if errorlevel 1 goto fail
exit /b 0

:fail
echo.
echo Could not start. Check that Python 3.11 or newer is installed, then read the message above.
pause
exit /b 1
