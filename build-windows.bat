@echo off
title Crypton - Windows Executable Builder
echo ===================================================
echo   Building Crypton Standalone Windows Executable
echo ===================================================
echo.

cd /d "%~dp0"

echo [1/3] Checking Python installation...
python --version
if %errorlevel% neq 0 (
    echo [ERROR] Python is not installed or not in PATH!
    echo Please install Python 3.9+ from python.org and check "Add to PATH".
    pause
    exit /b 1
)

echo.
echo [2/4] Checking ^& installing dependencies (preferring active or local venv)...
if not exist ".venv\Scripts\python.exe" (
    python -m venv .venv
)
set "PY_EXE=.venv\Scripts\python.exe"
if not exist "%PY_EXE%" set "PY_EXE=python"

"%PY_EXE%" -c "import PyInstaller, customtkinter, PIL, wsgidav, cheroot, argon2, cryptography, typer, rich, googleapiclient, google_auth_oauthlib, pytest" >nul 2>&1
if %errorlevel% neq 0 (
    "%PY_EXE%" -m pip install --upgrade pip
    "%PY_EXE%" -m pip install -e . pytest pyinstaller customtkinter pillow wsgidav cheroot argon2-cffi cryptography typer rich google-api-python-client google-auth-oauthlib google-auth-httplib2
) else (
    echo All required Python packages are already installed!
)

echo.
echo [3/4] Running test suite before compiling binary...
"%PY_EXE%" -m pytest -q
if %errorlevel% neq 0 (
    echo [ERROR] Tests failed! Aborting build so a broken executable is not produced.
    pause
    exit /b 1
)

echo.
echo [4/4] Compiling standalone Windows binary with PyInstaller...
"%PY_EXE%" -m PyInstaller crypton-windows.spec --noconfirm

if %errorlevel% equ 0 (
    echo.
    echo ===================================================
    echo  SUCCESS! Dist binary ready!
    echo ===================================================
    if exist "dist\crypton-windows.exe" (
        copy /y "dist\crypton-windows.exe" "dist\Crypton.exe" >nul
        if exist "..\.crypton" (
            copy /y "dist\crypton-windows.exe" "..\Crypton.exe" >nul
            if exist "..\crypton-windows.exe" del /f /q "..\crypton-windows.exe"
        )
    )
    echo.
    echo Done! Binary is at dist\Crypton.exe (and copied to parent USB root if present).
) else (
    echo.
    echo [ERROR] Build failed! Check the output above.
)

pause
