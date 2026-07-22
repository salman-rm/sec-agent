#!/bin/bash
hostnamectl set-hostname gateway
echo "gateway" > /etc/hostname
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
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-ip-forward.conf
sysctl -p /etc/sysctl.d/99-ip-forward.conf
apt-get install -y iptables-persistent
iptables -t nat -A POSTROUTING -s 10.10.10.0/24 -o enp0s3 -j MASQUERADE
netfilter-persistent save
netplan apply
echo "=== Gateway DONE ==="
ip addr show
