#!/bin/bash
# Deploy sec-agent on Server or PC VM
# Usage: sudo bash deploy.sh SERVER   (or PC)
# Downloads from: http://192.168.56.1:8000

set -e

VM_TYPE="${1:-SERVER}"
BASE_URL="http://192.168.56.1:8000"

echo "[*] Deploying sec-agent on $VM_TYPE..."

# Install Go if needed
if ! command -v go &>/dev/null; then
    echo "[*] Installing Go..."
    apt-get update -qq
    apt-get install -y golang-go
fi
echo "[*] Go: $(go version)"

# Download and extract source
mkdir -p /opt/sec-agent
cd /opt/sec-agent
echo "[*] Downloading source..."
wget -q -O src.tar.gz "$BASE_URL/src.tar.gz"
tar -xzf src.tar.gz
rm src.tar.gz

# Download config
if [ "$VM_TYPE" = "SERVER" ]; then
    wget -q -O sec_agent_config.json "$BASE_URL/server-config.json"
    echo "[*] Server config downloaded"
else
    wget -q -O sec_agent_config.json "$BASE_URL/pc-config.json"
    echo "[*] PC config downloaded"
fi

# Build
echo "[*] Building (this may take a minute)..."
GOOS=linux GOARCH=amd64 go build -o sec-agent ./cmd/agent/
chmod +x sec-agent
echo "[+] Build done!"

# Systemd service
cat > /etc/systemd/system/sec-agent.service << 'EOF'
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
echo "Status: systemctl status sec-agent"
echo "Logs:   journalctl -u sec-agent -f"
