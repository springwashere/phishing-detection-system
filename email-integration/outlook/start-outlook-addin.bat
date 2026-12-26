@echo off
echo ============================================
echo   PhishGuard Outlook Add-in Server
echo ============================================
echo.
echo Starting HTTPS server on https://localhost:3000 ...
echo.
cd /d "%~dp0"
npx -y http-server . -S -C "%USERPROFILE%\.office-addin-dev-certs\localhost.crt" -K "%USERPROFILE%\.office-addin-dev-certs\localhost.key" -p 3000 --cors -P http://127.0.0.1:8000
pause
