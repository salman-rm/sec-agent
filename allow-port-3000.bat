@echo off
echo [*] Adding firewall rule for port 3000 (sec-platform)...
netsh advfirewall firewall add rule name="SecPlatform Lab" dir=in action=allow protocol=TCP localport=3000
echo [+] Done! VMs can now reach sec-platform on port 3000.
pause
