@echo off
cd /d "%USERPROFILE%\OneDrive\Desktop\sec-agent"
echo ============================================
echo  Script Server - Running on port 8000
echo  Gateway can download scripts with wget
echo ============================================
echo.
echo [*] Your Windows IP (look for WiFi adapter):
ipconfig | findstr /i "IPv4"
echo.
echo [*] Starting HTTP server... (Ctrl+C to stop)
echo.
python -m http.server 8000
pause
