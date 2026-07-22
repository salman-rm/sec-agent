@echo off
setlocal enabledelayedexpansion
set VBOX="C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"

echo ============================================
echo  SEC Lab VM Setup Script
echo  Creating: Gateway, Server, PC
echo ============================================
echo.

:: ---- Detect real bridged network adapter ----
echo [*] Detecting network adapters...
%VBOX% list bridgedifs | findstr "^Name:" > %TEMP%\bridgedifs.txt
set BRIDGE_ADAPTER=
for /f "tokens=2,* delims=: " %%a in (%TEMP%\bridgedifs.txt) do (
    if "!BRIDGE_ADAPTER!"=="" set BRIDGE_ADAPTER=%%a %%b
)
set BRIDGE_ADAPTER=!BRIDGE_ADAPTER: =!
for /f "tokens=2,* delims=: " %%a in (%TEMP%\bridgedifs.txt) do (
    if "!BRIDGE_ADAPTER!"=="" (
        set BRIDGE_ADAPTER=%%a %%b
    )
)
:: Simpler: just get first Name line
for /f "skip=0 tokens=1,* delims=:" %%a in ('findstr "^Name:" %TEMP%\bridgedifs.txt') do (
    if "!BRIDGE_ADAPTER!"=="" set "BRIDGE_ADAPTER=%%b"
)
:: Trim leading space
if "!BRIDGE_ADAPTER:~0,1!"==" " set "BRIDGE_ADAPTER=!BRIDGE_ADAPTER:~1!"
echo [*] Using bridge adapter: !BRIDGE_ADAPTER!

:: ---- Create Host-Only Network vboxnet0 ----
echo.
echo [*] Creating Host-Only network (vboxnet0)...
%VBOX% hostonlyif create 2>nul
%VBOX% list hostonlyifs | findstr "vboxnet0" >nul 2>&1
if errorlevel 1 (
    echo [!] vboxnet0 not found, trying to configure first available...
    for /f "tokens=2 delims=:" %%a in ('%VBOX% list hostonlyifs ^| findstr "^Name:"') do (
        set HONET=%%a
        goto :gothonet
    )
) else (
    set HONET= vboxnet0
)
:gothonet
set "HONET=!HONET: =!"
echo [*] Host-only interface: !HONET!
%VBOX% hostonlyif ipconfig "!HONET!" --ip 192.168.56.1 --netmask 255.255.255.0

:: ---- VM base path ----
set VMPATH=%USERPROFILE%\VirtualBox VMs

:: ============================================
:: GATEWAY VM
:: ============================================
echo.
echo [*] Creating Gateway VM...
%VBOX% createvm --name "Gateway" --ostype "Ubuntu_64" --register
%VBOX% modifyvm "Gateway" --memory 1024 --cpus 1 --vram 32
%VBOX% modifyvm "Gateway" --graphicscontroller vmsvga
%VBOX% modifyvm "Gateway" --audio-driver none
%VBOX% modifyvm "Gateway" --usb off --usbehci off

:: Storage controller + disk
%VBOX% storagectl "Gateway" --name "SATA" --add sata --controller IntelAhci --portcount 2
%VBOX% createmedium disk --filename "%VMPATH%\Gateway\Gateway.vdi" --size 20000 --format VDI
%VBOX% storageattach "Gateway" --storagectl "SATA" --port 0 --device 0 --type hdd --medium "%VMPATH%\Gateway\Gateway.vdi"
%VBOX% storageattach "Gateway" --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium emptydrive

:: Network: NIC1=Bridged (internet), NIC2=Internal (LabNet)
%VBOX% modifyvm "Gateway" --nic1 bridged --bridgeadapter1 "!BRIDGE_ADAPTER!"
%VBOX% modifyvm "Gateway" --nic2 intnet --intnet2 "LabNet"
%VBOX% modifyvm "Gateway" --nictype1 82540EM --nictype2 82540EM

:: Boot order: DVD first
%VBOX% modifyvm "Gateway" --boot1 dvd --boot2 disk --boot3 none

echo [+] Gateway VM created!

:: ============================================
:: SERVER VM
:: ============================================
echo.
echo [*] Creating Server VM...
%VBOX% createvm --name "Server" --ostype "Ubuntu_64" --register
%VBOX% modifyvm "Server" --memory 2048 --cpus 2 --vram 32
%VBOX% modifyvm "Server" --graphicscontroller vmsvga
%VBOX% modifyvm "Server" --audio-driver none
%VBOX% modifyvm "Server" --usb off --usbehci off

%VBOX% storagectl "Server" --name "SATA" --add sata --controller IntelAhci --portcount 2
%VBOX% createmedium disk --filename "%VMPATH%\Server\Server.vdi" --size 25000 --format VDI
%VBOX% storageattach "Server" --storagectl "SATA" --port 0 --device 0 --type hdd --medium "%VMPATH%\Server\Server.vdi"
%VBOX% storageattach "Server" --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium emptydrive

:: Network: NIC1=Internal (LabNet), NIC2=Host-Only (sec-platform)
%VBOX% modifyvm "Server" --nic1 intnet --intnet1 "LabNet"
%VBOX% modifyvm "Server" --nic2 hostonly --hostonlyadapter2 "!HONET!"
%VBOX% modifyvm "Server" --nictype1 82540EM --nictype2 82540EM

%VBOX% modifyvm "Server" --boot1 dvd --boot2 disk --boot3 none
echo [+] Server VM created!

:: ============================================
:: PC VM
:: ============================================
echo.
echo [*] Creating PC VM...
%VBOX% createvm --name "PC" --ostype "Ubuntu_64" --register
%VBOX% modifyvm "PC" --memory 2048 --cpus 2 --vram 32
%VBOX% modifyvm "PC" --graphicscontroller vmsvga
%VBOX% modifyvm "PC" --audio-driver none
%VBOX% modifyvm "PC" --usb off --usbehci off

%VBOX% storagectl "PC" --name "SATA" --add sata --controller IntelAhci --portcount 2
%VBOX% createmedium disk --filename "%VMPATH%\PC\PC.vdi" --size 25000 --format VDI
%VBOX% storageattach "PC" --storagectl "SATA" --port 0 --device 0 --type hdd --medium "%VMPATH%\PC\PC.vdi"
%VBOX% storageattach "PC" --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium emptydrive

:: Network: NIC1=Internal (LabNet), NIC2=Host-Only (sec-platform)
%VBOX% modifyvm "PC" --nic1 intnet --intnet1 "LabNet"
%VBOX% modifyvm "PC" --nic2 hostonly --hostonlyadapter2 "!HONET!"
%VBOX% modifyvm "PC" --nictype1 82540EM --nictype2 82540EM

%VBOX% modifyvm "PC" --boot1 dvd --boot2 disk --boot3 none
echo [+] PC VM created!

:: ============================================
:: DONE
:: ============================================
echo.
echo ============================================
echo  All 3 VMs created successfully!
echo  Gateway : Bridged + LabNet
echo  Server  : LabNet + Host-Only (192.168.56.x)
echo  PC      : LabNet + Host-Only (192.168.56.x)
echo.
echo  Next: Attach the Xubuntu ISO to each VM
echo  and start installation.
echo ============================================
pause
