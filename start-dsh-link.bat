@echo off
rem Desktop shortcut entry: use desktop-direct mode (live sync with Desktop DSH).
rem Web-profile fallback is available as start-dsh-link-web.bat.
call "%~dp0start-dsh-link-desktop.bat" %*
exit /b %ERRORLEVEL%
