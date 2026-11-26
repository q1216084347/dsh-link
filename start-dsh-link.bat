@echo off
setlocal EnableExtensions EnableDelayedExpansion
set "EXIT_CODE=0"
title DSH Link - Quick Start

cd /d "%~dp0"
set "ROOT=%CD%"
set "CACHE=%ROOT%\.cache\tmp"
if not exist "%CACHE%" mkdir "%CACHE%"
set "TMPDIR=%CACHE%"
set "TEMP=%CACHE%"
set "TMP=%CACHE%"
set "npm_config_cache=%ROOT%\.cache\npm"
set "LINK_PORT=3082"
if defined DSH_LINK_PORT set "LINK_PORT=%DSH_LINK_PORT%"

rem Resolve node.exe: prefer known local installs, then PATH via temp file.
set "NODE_EXE="
if exist "%USERPROFILE%\.workbuddy\binaries\node\versions\22.22.2-6\node.exe" set "NODE_EXE=%USERPROFILE%\.workbuddy\binaries\node\versions\22.22.2-6\node.exe"
if not defined NODE_EXE if exist "%LOCALAPPDATA%\hermes\node\node.exe" set "NODE_EXE=%LOCALAPPDATA%\hermes\node\node.exe"
if not defined NODE_EXE (
  where node > "%CACHE%\node-path.txt" 2>nul
  if exist "%CACHE%\node-path.txt" set /p NODE_EXE=< "%CACHE%\node-path.txt"
)
if not defined NODE_EXE (
  echo [ERROR] Node.js 22+ not found. Please install Node.js first.
  pause
  exit /b 1
)

echo.
echo   ==========================================
echo    DSH Link Quick Start
echo   ------------------------------------------
echo   Folder: %ROOT%
echo   Node:   %NODE_EXE%
echo   Starting DSH Web and gateway, please wait...
echo.

powershell -NoProfile -Command "try{$r=Invoke-WebRequest -UseBasicParsing ('http://127.0.0.1:'+'%LINK_PORT%' + '/dsh-link/health') -TimeoutSec 2; exit [int]($r.StatusCode -ne 200)}catch{exit 1}"
if not errorlevel 1 (
  echo   Gateway already running. Opening control panel...
  start "" "http://127.0.0.1:%LINK_PORT%/dsh-link/admin"
  goto :done
)

echo   Starting up, control panel will open automatically.
echo   Control panel: http://127.0.0.1:%LINK_PORT%/dsh-link/admin
echo   Press Ctrl+C or close this window to stop services.
echo.

set "EXIT_CODE=0"
"%NODE_EXE%" "%ROOT%\bin\start-all.mjs"
set "EXIT_CODE=%ERRORLEVEL%"

:done
echo.
if not "%EXIT_CODE%"=="0" (
  echo   [ERROR] Startup failed. Check the messages above and .cache\tmp\start-all.log
) else (
  echo   Services stopped.
)
pause
exit /b %EXIT_CODE%
