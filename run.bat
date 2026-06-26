@echo off
setlocal
REM PhishingDetector portable launcher.
REM Double click this file after extracting the project.

cd /d "%~dp0"

set "VENV_PY=.venv\Scripts\python.exe"
set "VENV_PYW=.venv\Scripts\pythonw.exe"

if exist "%VENV_PY%" goto install_deps

where py >nul 2>nul
if not errorlevel 1 (
    py -3.11 -c "import sys; raise SystemExit(0 if sys.version_info[:2] == (3, 11) else 1)" >nul 2>nul
    if not errorlevel 1 (
        py -3.11 -m venv .venv
        goto install_deps
    )
)

where python >nul 2>nul
if not errorlevel 1 (
    python -c "import sys; raise SystemExit(0 if sys.version_info[:2] == (3, 11) else 1)" >nul 2>nul
    if not errorlevel 1 (
        python -m venv .venv
        goto install_deps
    )
)

echo [ERROR] Python 3.11 was not found.
echo Please install Python 3.11.x, then run this file again.
pause
exit /b 1

:install_deps
"%VENV_PY%" -m pip install --upgrade pip -i https://pypi.tuna.tsinghua.edu.cn/simple
"%VENV_PY%" tools\maintenance\auto_install_missing_deps.py --python "%VENV_PY%" --with-optional
if errorlevel 1 (
    echo [ERROR] Dependency installation failed. Please check the messages above.
    pause
    exit /b 1
)

if exist "%VENV_PYW%" (
    start "" "%VENV_PYW%" main.py
) else (
    start "" "%VENV_PY%" main.py
)
exit /b 0
