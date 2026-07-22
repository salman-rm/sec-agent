@echo off
setlocal enabledelayedexpansion
set VBOX="C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"

echo ============================================
echo  Attach Ubuntu ISO to all 3 VMs
echo ============================================
echo.

:: Find the ISO - check common locations and versions
set ISO=
for %%F in (ubuntu-22.04.5-desktop-amd64.iso ubuntu-22.04.4-desktop-amd64.iso ubuntu-22.04.3-desktop-amd64.iso) do (
    if "!ISO!"=="" (
        if exist "%USERPROFILE%\Downloads\%%F" set "ISO=%USERPROFILE%\Downloads\%%F"
        if exist "%USERPROFILE%\Desktop\%%F" set "ISO=%USERPROFILE%\Desktop\%%F"
        if exist "%USERPROFILE%\OneDrive\Desktop\%%F" set "ISO=%USERPROFILE%\OneDrive\Desktop\%%F"
    )
)

if "!ISO!"=="" (
    echo [!] ISO not found in Downloads or Desktop!
    echo     Expected: ubuntu-22.04.5-desktop-amd64.iso
    pause
    exit /b 1
)

echo [*] Found ISO: !ISO!
echo.

:: Attach to all 3 VMs
for %%V in (Gateway Server PC) do (
    echo [*] Attaching ISO to %%V...
    %VBOX% storageattach "%%V" --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium "!ISO!"
    if errorlevel 1 (
        echo [!] Failed for %%V
    ) else (
        echo [+] %%V - ISO attached!
    )
)

echo.
echo ============================================
echo  ISO attached to all VMs!
echo  Now start each VM to begin installation.
echo ============================================
echo.
pause
