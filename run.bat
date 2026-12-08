@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe goto nosetup
echo Starting... loading TensorFlow can take half a minute.
set OPEN_BROWSER=1
.venv\Scripts\python.exe app.py
pause
exit /b 0

:nosetup
echo Run setup.bat first.
pause
exit /b 1
