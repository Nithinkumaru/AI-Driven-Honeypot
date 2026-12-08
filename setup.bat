@echo off
rem First-time setup: private Python environment, packages and trained models.
cd /d "%~dp0"
python -c "import sys; sys.exit(0 if (3, 10) <= sys.version_info[:2] <= (3, 13) else 1)"
if errorlevel 1 goto wrongpython
if not exist .venv python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 goto failed
if not exist .env copy .env.example .env >nul
.venv\Scripts\python.exe train_gan.py
if errorlevel 1 goto failed
echo.
echo Setup finished. Start the project with run.bat
pause
exit /b 0

:wrongpython
echo Python 3.10 to 3.13 is needed. Install Python 3.11 from python.org,
echo tick "Add python.exe to PATH", then run setup.bat again.
pause
exit /b 1

:failed
echo.
echo Setup did not finish. Read the message above.
pause
exit /b 1
