@echo off
cd /d "%~dp0"

REM Elevate if not admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Elevating to Administrator...
    powershell -NoProfile -Command "Start-Process cmd -ArgumentList '/c \"\"%~f0\"\"' -Verb RunAs"
    exit /b %ERRORLEVEL%
)

set "WORK=%~dp0"
set "APPROOT=%WORK%Get-VSSFail\"
set "PS1=%APPROOT%Get-VSSFail.ps1"
set "URL=https://raw.githubusercontent.com/syseng-dg2024/Get-WindowsUpdate/main/Get-VSSFail.ps1"

REM Create the application folder
if not exist "%APPROOT%" mkdir "%APPROOT%"

REM Download if the script is missing
if not exist "%PS1%" (
    echo Get-WindowsUpdate.ps1 not found. Downloading latest from GitHub...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -UseBasicParsing -Uri '%URL%' -OutFile '%PS1%'"
    if not exist "%PS1%" (
        echo ERROR: Download failed. Check internet access to github.com.
        pause
        exit /b 1
    )
)

REM Run in place
powershell.exe -ExecutionPolicy Bypass -NoProfile -File "%PS1%"
exit /b %ERRORLEVEL%