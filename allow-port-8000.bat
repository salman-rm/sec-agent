@echo off
echo [*] Adding firewall rule for port 8000...
netsh advfirewall firewall add rule name="SecAgent Lab Server" dir=in action=allow protocol=TCP localport=8000
echo [+] Done! VMs can now reach the HTTP server.
pause
