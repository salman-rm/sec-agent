@echo off
setlocal enabledelayedexpansion
set VBOX="C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
set SHARE_PATH=%USERPROFILE%\OneDrive\Desktop\sec-agent

echo ============================================
echo  Setup Shared Folder: sec-agent
echo  VMs: Server + PC
echo ============================================
echo.
echo [*] Share path: !SHARE_PATH!

for %%V in (Server PC) do (
    echo [*] Adding shared folder to %%V...
    %VBOX% sharedfolder add "%%V" --name "sec-agent" --hostpath "!SHARE_PATH!" --automount --auto-mount-point "/media/sf_sec-agent"
    if errorlevel 1 (
        echo [!] Failed (may already exist)
    ) else (
        echo [+] %%V - shared folder added!
    )
)

echo.
echo ============================================
echo  Shared folder 'sec-agent' added!
echo  Inside each VM after Guest Additions:
echo    ls /media/sf_sec-agent
echo ============================================
pause
