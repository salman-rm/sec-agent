@echo off
set VBOX="C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
set GA_ISO="C:\Program Files\Oracle\VirtualBox\VBoxGuestAdditions.iso"

echo [*] Attaching Guest Additions ISO to all VMs...

for %%V in (Gateway Server PC) do (
    %VBOX% storageattach "%%V" --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium %GA_ISO%
    echo [+] %%V - done
)

echo.
echo ============================================
echo  Now inside each VM:
echo  1. Open Files app - you'll see a CD
echo  2. Open Terminal and run:
echo     sudo /media/cdrom/VBoxLinuxAdditions.run
echo  3. Restart the VM
echo  4. Copy-paste will work!
echo ============================================
pause
