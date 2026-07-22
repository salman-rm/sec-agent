@echo off
set VBOX="C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
set WS=SEC-Workstation-01
set SRV=SEC-Target-01

echo [*] Logging into Workstation VM...
%VBOX% controlvm "%WS%" keyboardputstring "root"
%VBOX% controlvm "%WS%" keyboardputscancode 1c 9c
timeout /t 1 /nobreak >nul
%VBOX% controlvm "%WS%" keyboardputstring "root"
%VBOX% controlvm "%WS%" keyboardputscancode 1c 9c
timeout /t 3 /nobreak >nul

echo [*] Setting hostname...
%VBOX% controlvm "%WS%" keyboardputstring "hostname sec-workstation"
%VBOX% controlvm "%WS%" keyboardputscancode 1c 9c
timeout /t 1 /nobreak >nul

echo [*] Installing XFCE desktop...
%VBOX% controlvm "%WS%" keyboardputstring "apk add xfce4 xfce4-terminal xfce4-screensaver lightdm lightdm-gtk-greeter dbus xf86-video-vmware xf86-input-mouse xf86-input-keyboard virtualbox-guest-additions --no-cache"
%VBOX% controlvm "%WS%" keyboardputscancode 1c 9c
timeout /t 60 /nobreak >nul

echo [*] Setting up autostart...
%VBOX% controlvm "%WS%" keyboardputstring "rc-update add lightdm default && rc-update add dbus default"
%VBOX% controlvm "%WS%" keyboardputscancode 1c 9c
timeout /t 2 /nobreak >nul

echo [*] Now doing same for Server VM...
%VBOX% controlvm "%SRV%" keyboardputstring "root"
%VBOX% controlvm "%SRV%" keyboardputscancode 1c 9c
timeout /t 1 /nobreak >nul
%VBOX% controlvm "%SRV%" keyboardputstring "root"
%VBOX% controlvm "%SRV%" keyboardputscancode 1c 9c
timeout /t 3 /nobreak >nul

%VBOX% controlvm "%SRV%" keyboardputstring "apk add xfce4 xfce4-terminal xfce4-screensaver lightdm lightdm-gtk-greeter dbus xf86-video-vmware xf86-input-mouse xf86-input-keyboard virtualbox-guest-additions --no-cache"
%VBOX% controlvm "%SRV%" keyboardputscancode 1c 9c
timeout /t 60 /nobreak >nul

%VBOX% controlvm "%SRV%" keyboardputstring "rc-update add lightdm default && rc-update add dbus default"
%VBOX% controlvm "%SRV%" keyboardputscancode 1c 9c
timeout /t 2 /nobreak >nul

echo [*] Rebooting both VMs to boot into GUI...
%VBOX% controlvm "%WS%" keyboardputstring "reboot"
%VBOX% controlvm "%WS%" keyboardputscancode 1c 9c
timeout /t 2 /nobreak >nul
%VBOX% controlvm "%SRV%" keyboardputstring "reboot"
%VBOX% controlvm "%SRV%" keyboardputscancode 1c 9c

echo Done! VMs will reboot into XFCE desktop in ~2 mins.
