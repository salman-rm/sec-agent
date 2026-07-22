#!/bin/bash
# Gateway post-install network setup
# Run as: sudo bash gateway-setup.sh

set -e

echo "=== Configuring Gateway ==="

# Set hostname
hostnamectl set-hostname gateway
echo "gateway" > /etc/hostname

# Write netplan config
cat > /etc/netplan/01-lab.yaml << 'EOF'
network:
  version: 2
  ethernets:
    enp0s3:
      dhcp4: true
    enp0s8:
      addresses:
        - 10.10.10.1/24
      nameservers:
        addresses: [8.8.8.8, 8.8.4.4]
EOF

# Enable IP forwarding
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-ip-forward.conf
sysctl -p /etc/sysctl.d/99-ip-forward.conf

# Enable NAT (masquerade from LabNet to internet)
apt-get install -y iptables-persistent
iptables -t nat -A POSTROUTING -s 10.10.10.0/24 -o enp0s3 -j MASQUERADE
netfilter-persistent save

# Apply netplan
netplan apply

echo ""
echo "=== Gateway setup done! ==="
echo "enp0s3: DHCP (internet)"
echo "enp0s8: 10.10.10.1/24 (LabNet)"
ip addr show
