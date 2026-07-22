@echo off
setlocal enabledelayedexpansion
set VBOX="C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"

echo ============================================
echo  Fix VM Network Adapters
echo  Fixing: Gateway / Server / PC
echo ============================================
echo.

:: ---- Detect bridged adapter (KEEP SPACES!) ----
echo [*] Detecting bridged adapter...
set BRIDGE_ADAPTER=
for /f "tokens=*" %%a in ('%VBOX% list bridgedifs ^| findstr /b "Name:"') do (
    if "!BRIDGE_ADAPTER!"=="" (
        set "LINE=%%a"
        set "BRIDGE_ADAPTER=!LINE:Name: =!"
    )
)
echo [*] Bridged adapter: [!BRIDGE_ADAPTER!]

:: ---- Create Host-Only adapter if needed ----
echo.
echo [*] Ensuring Host-Only adapter exists...
%VBOX% hostonlyif create >nul 2>&1

set HONET=
for /f "tokens=*" %%a in ('%VBOX% list hostonlyifs ^| findstr /b "Name:"') do (
    if "!HONET!"=="" (
        set "LINE=%%a"
        set "HONET=!LINE:Name: =!"
    )
)
echo [*] Host-Only adapter: [!HONET!]

:: Configure host-only IP
echo [*] Configuring Host-Only IP 192.168.56.1 ...
%VBOX% hostonlyif ipconfig "!HONET!" --ip 192.168.56.1 --netmask 255.255.255.0

:: Enable DHCP on host-only (192.168.56.101-200)
%VBOX% dhcpserver add --ifname "!HONET!" --ip 192.168.56.100 --netmask 255.255.255.0 --lowerip 192.168.56.101 --upperip 192.168.56.200 --enable >nul 2>&1
%VBOX% dhcpserver modify --ifname "!HONET!" --ip 192.168.56.100 --netmask 255.255.255.0 --lowerip 192.168.56.101 --upperip 192.168.56.200 --enable >nul 2>&1

:: ---- Fix Gateway NIC1 (bridged) ----
echo.
echo [*] Fixing Gateway: NIC1 = Bridged [!BRIDGE_ADAPTER!]
%VBOX% modifyvm "Gateway" --nic1 bridged --bridgeadapter1 "!BRIDGE_ADAPTER!"
if errorlevel 1 (
    echo [!] Gateway NIC1 fix failed
) else (
    echo [+] Gateway NIC1 OK
)

:: ---- Fix Server NIC2 (host-only) ----
echo [*] Fixing Server: NIC2 = Host-Only [!HONET!]
%VBOX% modifyvm "Server" --nic2 hostonly --hostonlyadapter2 "!HONET!"
if errorlevel 1 (
    echo [!] Server NIC2 fix failed
) else (
    echo [+] Server NIC2 OK
)

:: ---- Fix PC NIC2 (host-only) ----
echo [*] Fixing PC: NIC2 = Host-Only [!HONET!]
%VBOX% modifyvm "PC" --nic2 hostonly --hostonlyadapter2 "!HONET!"
if errorlevel 1 (
    echo [!] PC NIC2 fix failed
) else (
    echo [+] PC NIC2 OK
)

echo.
echo ============================================
echo  ADAPTERS FIXED!
echo  Gateway NIC1: Bridged [!BRIDGE_ADAPTER!]
echo  Server  NIC2: Host-Only [!HONET!]
echo  PC      NIC2: Host-Only [!HONET!]
echo ============================================
echo.
pause
