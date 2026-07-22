@echo off
set VBOX="C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"

echo ============================================
echo  Auto-Type into Gateway VM
echo ============================================
echo.
echo STEP 1: Click on the Gateway VM window
echo STEP 2: Click on the Terminal inside it
echo STEP 3: Come back here and press any key
echo.
echo After pressing key, you have 5 seconds to
echo click back on Gateway Terminal!
echo.
pause

echo Sending in 5...
timeout /t 1 /nobreak >nul
echo 4...
timeout /t 1 /nobreak >nul
echo 3...
timeout /t 1 /nobreak >nul
echo 2...
timeout /t 1 /nobreak >nul
echo 1...
timeout /t 1 /nobreak >nul

%VBOX% controlvm Gateway keyboardputstring "curl 172.20.10.2:8000/r|sudo bash"
timeout /t 1 /nobreak >nul
%VBOX% controlvm Gateway keyboardputscancode 1c 9c

echo [+] Command sent! Check Gateway terminal.
pause
