@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title static_analyzer - Final Windows Builder

echo ================================================
echo static_analyzer - FINAL WINDOWS BUILDER
echo ================================================
echo.
echo This builds the installer ONCE. End users only double-click Setup.exe.
echo.

set "PY_CMD="
where py >nul 2>&1
if not errorlevel 1 set "PY_CMD=py -3"
if not defined PY_CMD (
    where python >nul 2>&1
    if not errorlevel 1 set "PY_CMD=python"
)
if not defined PY_CMD (
    echo [ERROR] Install Python 3.12+ on this BUILD computer.
    echo https://www.python.org/downloads/windows/
    goto :failed
)

if not exist ".venv\Scripts\python.exe" (
    echo [1/6] Preparing a private Python build environment...
    %PY_CMD% -m venv .venv
    if errorlevel 1 goto :failed
)
set "PYTHON=.venv\Scripts\python.exe"

 echo [2/6] Installing build tools...
"%PYTHON%" -m pip install --disable-pip-version-check --upgrade pyinstaller
if errorlevel 1 goto :failed

 echo [3/6] Running analyzer tests...
"%PYTHON%" -m unittest discover -s tests -v
if errorlevel 1 goto :failed

 echo [4/6] Building app...
"%PYTHON%" -m PyInstaller --noconfirm --clean --windowed --onedir --name static_analyzer --icon "assets\app.ico" --add-data "assets;assets" main.py
if errorlevel 1 goto :failed
if not exist "dist\static_analyzer\static_analyzer.exe" goto :failed

set "ISCC="
if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not defined ISCC if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if not defined ISCC if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
if not defined ISCC if exist "%LOCALAPPDATA%\Inno Setup 6\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Inno Setup 6\ISCC.exe"
if not defined ISCC (
    for /f "delims=" %%G in ('where ISCC.exe 2^>nul') do if not defined ISCC set "ISCC=%%G"
)
if not defined ISCC (
    echo [ERROR] Inno Setup 6 compiler ISCC.exe was not found.
    echo Install Inno Setup 6 for this BUILD computer:
    echo https://jrsoftware.org/isdl.php
    goto :failed
)

echo [5/6] Compiling single-file Setup.exe...
"%ISCC%" "installer\windows.iss"
if errorlevel 1 goto :failed
if not exist "release\static_analyzer_Setup.exe" goto :failed

echo [6/6] Creating the FINAL zip - Setup.exe only...
"%PYTHON%" package_release.py
if errorlevel 1 goto :failed

echo.
echo [SUCCESS] FINAL_RELEASE\static_analyzer_Windows.zip
echo Share only this ZIP. It contains only static_analyzer_Setup.exe.
start "" "%cd%\FINAL_RELEASE"
pause
exit /b 0

:failed
echo.
echo [FAILED] Build was not completed.
echo Review the first ERROR above, then double-click BUILD_INSTALLER.bat again.
pause
exit /b 1
