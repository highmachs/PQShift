@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"
title PQShift Setup - Post-Quantum Signature and Ethereum Migration Engine

if not exist ".env" (
    copy /y ".env.example" ".env" >nul
    echo [INFO] Created .env from .env.example.
    echo [INFO] Edit .env with your target dependency paths before continuing.
    pause
    exit /b 0
)

for /f "usebackq delims=" %%I in (`wsl -- wslpath -u "%~dp0"`) do set "WSL_PROJECT_DIR=%%I"
wsl -- bash "%WSL_PROJECT_DIR%/scripts/setup_env.sh"

echo.
pause
exit /b 0
