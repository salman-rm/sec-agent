#!/bin/bash
# PC post-install network setup
# Run as: sudo bash pc-setup.sh

set -e

echo "=== Configuring PC ==="

# Set hostname
hostnamectl set-hostname sec-pc
echo "sec-pc" > /etc/hostname

# Write netplan config
cat > /etc/netplan/01-lab.yaml << 'EOF'
network:
  version: 2
  ethernets:
    enp0s3:
      addresses:
        - 10.10.10.20/24
      routes:
        - to: default
          via: 10.10.10.1
      nameservers:
        addresses: [8.8.8.8, 8.8.4.4]
    enp0s8:
      dhcp4: true
EOF

# Apply netplan
netplan apply

echo ""
echo "=== PC setup done! ==="
echo "enp0s3: 10.10.10.20/24 (LabNet, gw 10.10.10.1)"
echo "enp0s8: DHCP 192.168.56.x (host-only)"
ip addr show
