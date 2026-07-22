#!/bin/bash
hostnamectl set-hostname sec-pc
echo "sec-pc" > /etc/hostname
printf 'network:\n  version: 2\n  ethernets:\n    enp0s3:\n      addresses:\n        - 10.10.10.20/24\n      routes:\n        - to: default\n          via: 10.10.10.1\n      nameservers:\n        addresses: [8.8.8.8, 8.8.4.4]\n    enp0s8:\n      dhcp4: true\n' | tee /etc/netplan/01-lab.yaml
netplan apply
echo "=== PC DONE ==="
ip addr show
