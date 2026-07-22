"""
setup-workstation.py
SSH into the Workstation VM (at 192.168.56.101 after clone boot),
change IP to 192.168.56.102, hostname to sec-workstation,
deploy agent config and start the agent.
"""
import paramiko, time, sys, os

AGENT_BINARY = os.path.join(os.path.dirname(__file__), 'sec-agent-linux')
VM_USER = 'root'
VM_PASS = 'root'
NEW_IP   = '192.168.56.102'
HOSTNAME = 'sec-workstation'

# Agent config for workstation
AGENT_CONFIG = '''{
  "api_url": "http://192.168.56.1:3000",
  "uid": "q4KfYkGLefhb8KmlZZdNYMyQMyy2",
  "agent_id": "agent_vm_workstation_01",
  "token": "a3f7c2e1d0b894561f2e3a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7",
  "device_id": "vm-workstation-01",
  "subnet": "192.168.56.0/24"
}'''

# Try both IPs (workstation clone starts at .101, might conflict)
for target_ip in ['192.168.56.101', '192.168.56.102']:
    print(f'[*] Trying {target_ip}...')
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        ssh.connect(target_ip, username=VM_USER, password=VM_PASS, timeout=5)
        # Check hostname to make sure we're on the workstation, not the server
        _, out, _ = ssh.exec_command('hostname')
        hn = out.read().decode().strip()
        print(f'  hostname: {hn}')
        if hn == 'sec-target':
            # This is the server — skip
            print('  [!] This is the server VM, skipping')
            ssh.close()
            continue
        print(f'[+] Connected to workstation at {target_ip}')
        break
    except Exception as e:
        print(f'  [-] {e}')
        ssh = None
        continue
else:
    # Only server is up — workstation might still be at .101 but hostname matches
    # Try .101 again without hostname check
    print('[*] Retrying 192.168.56.101 (clone should be there)...')
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        ssh.connect('192.168.56.101', username=VM_USER, password=VM_PASS, timeout=8)
        print('[+] Connected')
    except Exception as e:
        print(f'[!] Connection failed: {e}')
        sys.exit(1)

# Change hostname
print('[*] Setting hostname...')
ssh.exec_command(f'hostname {HOSTNAME}')
time.sleep(0.5)

# Change IP on eth1 (Host-Only adapter)
print(f'[*] Changing IP to {NEW_IP}...')
ip_script = f"""
# Remove old eth1 config and set new static IP
ip addr flush dev eth1 2>/dev/null || true
ip addr add {NEW_IP}/24 dev eth1
ip link set eth1 up
echo "auto eth1" >> /etc/network/interfaces
echo "iface eth1 inet static" >> /etc/network/interfaces
echo "    address {NEW_IP}" >> /etc/network/interfaces
echo "    netmask 255.255.255.0" >> /etc/network/interfaces
echo "{NEW_IP}" > /tmp/new_ip_done
"""
ssh.exec_command(ip_script)
time.sleep(2)

# Upload agent config
print('[*] Writing agent config...')
with ssh.open_sftp() as sftp:
    with sftp.open('/root/sec_agent_config.json', 'w') as f:
        f.write(AGENT_CONFIG)
    # Upload agent binary if it exists
    if os.path.exists(AGENT_BINARY):
        print('[*] Uploading agent binary...')
        sftp.put(AGENT_BINARY, '/root/sec-agent-linux')

# Kill old agent, start new one
print('[*] Starting agent...')
ssh.exec_command('pkill -f sec-agent-linux 2>/dev/null; sleep 1')
time.sleep(1)
_, out, _ = ssh.exec_command('chmod +x /root/sec-agent-linux && nohup /root/sec-agent-linux /root/sec_agent_config.json > /root/agent.log 2>&1 & sleep 2 && echo STARTED && ps aux | grep sec-agent | grep -v grep')
result = out.read().decode()
print(result)

if 'STARTED' in result or 'sec-agent' in result:
    print(f'\n[+] Workstation agent started at {NEW_IP}!')
else:
    print('[!] Agent may not have started. Check /root/agent.log')

ssh.close()
print('[*] Done.')
