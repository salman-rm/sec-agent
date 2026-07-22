@echo off
echo [*] Registering sec-server and sec-pc in Firestore...
cd /d "%USERPROFILE%\OneDrive\Desktop\sec-platform"
node add-lab-agents.mjs
echo.
echo [*] Done! Press any key to close.
pause
