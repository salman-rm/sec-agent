#!/bin/bash
# Build and deploy sec-agent on this VM
# Run as: sudo bash build-and-deploy-agent.sh SERVER|PC
# Requires: internet access (via Gateway)

set -e

VM_TYPE="${1:-SERVER}"
UID_VAL="q4KfYkGLefhb8KmlZZdNYMyQMyy2"
API_URL="http://192.168.56.1:3000"  # sec-platform on host

# Install Go if not already installed
if ! command -v go &>/dev/null; then
    echo "[*] Installing Go..."
    apt-get update -qq
    apt-get install -y golang-go
fi

echo "[*] Go version: $(go version)"

# Create agent directory
mkdir -p /opt/sec-agent
cd /opt/sec-agent

# Check if source is available via shared folder
if [ -d "/media/sf_sec-agent" ]; then
    echo "[*] Copying source from shared folder..."
    cp -r /media/sf_sec-agent/* .
else
    echo "[!] No shared folder found."
    echo "    Please copy source to /opt/sec-agent manually or set up VirtualBox shared folder"
    echo "    Then run this script again."
    exit 1
fi

# Build the binary
echo "[*] Building sec-agent..."
GOOS=linux GOARCH=amd64 go build -o sec-agent ./cmd/agent/
chmod +x sec-agent
echo "[+] Build done: /opt/sec-agent/sec-agent"

# Generate unique agent config
if [ "$VM_TYPE" = "SERVER" ]; then
    AGENT_NAME="sec-server"
    DEVICE_IP="10.10.10.10"
else
    AGENT_NAME="sec-pc"
    DEVICE_IP="10.10.10.20"
fi

AGENT_ID="agent_$(echo $UID_VAL | head -c 8)_$(cat /proc/sys/kernel/random/uuid | head -c 8)"

cat > /opt/sec-agent/sec_agent_config.json << EOF
{
  "api_url": "$API_URL",
  "uid": "$UID_VAL",
  "agent_id": "$AGENT_ID",
  "token": "$(cat /dev/urandom | tr -dc 'a-f0-9' | head -c 64)",
  "device_id": "$(cat /proc/sys/kernel/random/uuid)",
  "subnet": "192.168.56.0/24"
}
EOF

echo "[+] Config written to /opt/sec-agent/sec_agent_config.json"

# Create systemd service
cat > /etc/systemd/system/sec-agent.service << EOF
[Unit]
Description=SEC Platform Agent
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/sec-agent
ExecStart=/opt/sec-agent/sec-agent
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable sec-agent
systemctl start sec-agent

echo ""
echo "=== sec-agent deployed and running! ==="
echo "Check status: systemctl status sec-agent"
echo "View logs:    journalctl -u sec-agent -f"
