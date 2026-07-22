@echo off
setlocal
set VBOX="C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
set WS=SEC-Workstation-01
set SRV=SEC-Target-01

echo ============================================
echo  XFCE Install Script - sec-platform
echo  Waiting 3s for VM consoles to be ready...
echo ============================================
timeout /t 3 /nobreak >nul

:: =============================================
:: WORKSTATION VM
:: =============================================
echo.
echo [WS] Sending Enter to wake login prompt...
%VBOX% controlvm "%WS%" keyboardputscancode 1c 9c
timeout /t 2 /nobreak >nul

echo [WS] Typing username: root
%VBOX% controlvm "%WS%" keyboardputstring "root"
%VBOX% controlvm "%WS%" keyboardputscancode 1c 9c
timeout /t 2 /nobreak >nul

echo [WS] Typing password: root
%VBOX% controlvm "%WS%" keyboardputstring "root"
%VBOX% controlvm "%WS%" keyboardputscancode 1c 9c
timeout /t 4 /nobreak >nul

echo [WS] Verifying we are logged in...
%VBOX% controlvm "%WS%" keyboardputstring "echo LOGGED_IN"
%VBOX% controlvm "%WS%" keyboardputscancode 1c 9c
timeout /t 2 /nobreak >nul

echo [WS] Setting hostname to sec-workstation...
%VBOX% controlvm "%WS%" keyboardputstring "hostname sec-workstation"
%VBOX% controlvm "%WS%" keyboardputscancode 1c 9c
timeout /t 1 /nobreak >nul

echo [WS] Installing XFCE4 + LightDM (this takes 3-5 min, waiting 300s)...
%VBOX% controlvm "%WS%" keyboardputstring "apk add --no-cache xfce4 xfce4-terminal lightdm lightdm-gtk-greeter dbus xf86-video-vmware xf86-input-mouse xf86-input-keyboard && echo WS_INSTALL_DONE"
%VBOX% controlvm "%WS%" keyboardputscancode 1c 9c
echo [WS] Waiting 300 seconds for download+install...
timeout /t 300 /nobreak >nul

echo [WS] Enabling dbus and lightdm services...
%VBOX% controlvm "%WS%" keyboardputstring "rc-update add dbus default"
%VBOX% controlvm "%WS%" keyboardputscancode 1c 9c
timeout /t 2 /nobreak >nul
%VBOX% controlvm "%WS%" keyboardputstring "rc-update add lightdm default"
%VBOX% controlvm "%WS%" keyboardputscancode 1c 9c
timeout /t 2 /nobreak >nul

echo [WS] Writing persistent hostname...
%VBOX% controlvm "%WS%" keyboardputstring "echo sec-workstation > /etc/hostname"
%VBOX% controlvm "%WS%" keyboardputscancode 1c 9c
timeout /t 1 /nobreak >nul

echo [WS] Done! Rebooting workstation into GUI...
%VBOX% controlvm "%WS%" keyboardputstring "reboot"
%VBOX% controlvm "%WS%" keyboardputscancode 1c 9c
timeout /t 5 /nobreak >nul

:: =============================================
:: SERVER VM
:: =============================================
echo.
echo [SRV] Sending Enter to wake login prompt...
%VBOX% controlvm "%SRV%" keyboardputscancode 1c 9c
timeout /t 2 /nobreak >nul

echo [SRV] Typing username: root
%VBOX% controlvm "%SRV%" keyboardputstring "root"
%VBOX% controlvm "%SRV%" keyboardputscancode 1c 9c
timeout /t 2 /nobreak >nul

echo [SRV] Typing password: root
%VBOX% controlvm "%SRV%" keyboardputstring "root"
%VBOX% controlvm "%SRV%" keyboardputscancode 1c 9c
timeout /t 4 /nobreak >nul

echo [SRV] Installing XFCE4 + LightDM (waiting 300s)...
%VBOX% controlvm "%SRV%" keyboardputstring "apk add --no-cache xfce4 xfce4-terminal lightdm lightdm-gtk-greeter dbus xf86-video-vmware xf86-input-mouse xf86-input-keyboard && echo SRV_INSTALL_DONE"
%VBOX% controlvm "%SRV%" keyboardputscancode 1c 9c
echo [SRV] Waiting 300 seconds...
timeout /t 300 /nobreak >nul

echo [SRV] Enabling services...
%VBOX% controlvm "%SRV%" keyboardputstring "rc-update add dbus default"
%VBOX% controlvm "%SRV%" keyboardputscancode 1c 9c
timeout /t 2 /nobreak >nul
%VBOX% controlvm "%SRV%" keyboardputstring "rc-update add lightdm default"
%VBOX% controlvm "%SRV%" keyboardputscancode 1c 9c
timeout /t 2 /nobreak >nul

echo [SRV] Rebooting server into GUI...
%VBOX% controlvm "%SRV%" keyboardputstring "reboot"
%VBOX% controlvm "%SRV%" keyboardputscancode 1c 9c

echo.
echo ============================================
echo  Both VMs rebooting into XFCE desktop!
echo  Watch the VM console windows.
echo ============================================
pause
