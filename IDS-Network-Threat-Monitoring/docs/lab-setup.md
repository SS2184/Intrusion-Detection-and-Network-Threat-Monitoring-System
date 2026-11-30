# Lab Setup — Building the Isolated Virtual Network

This document describes how the 4-VM lab network was built in VirtualBox.

## Requirements
- VirtualBox (host: Windows)
- Ubuntu Server ISO (for 3 VMs)
- Kali Linux VirtualBox image (for the attacker)
- CPU virtualization (VT-x / AMD-V) enabled in the BIOS
- ~60 GB free disk, 16 GB RAM recommended

## Step 1 — Base Ubuntu VM
1. Create a VM `ubuntu-base`: 2048 MB RAM, 2 CPUs, 20 GB disk.
2. Network:
   - Adapter 1: NAT (internet for updates)
   - Adapter 2: Internal Network, name `labnet`
3. Install Ubuntu Server. During install, enable **OpenSSH server**.
4. Update and power off:
   ```bash
   sudo apt update && sudo apt upgrade -y
   sudo poweroff
   ```

## Step 2 — Clone into three machines
Clone `ubuntu-base` three times (Full clone, "Generate new MAC addresses"):
`monitor`, `target-server`, `normal-user`.

Set memory and promiscuous mode:

| VM | RAM | Adapter 2 Promiscuous Mode |
|---|---|---|
| monitor | 3072 MB | Allow All |
| target-server | 1024 MB | Deny |
| normal-user | 512 MB | Deny |

## Step 3 — Give each VM its name and lab IP
On each VM (change the hostname and address per machine):
```bash
sudo hostnamectl set-hostname target-server
sudo netplan set "ethernets.enp0s8.addresses=[10.10.10.20/24]"
sudo netplan apply
ip a show enp0s8     # confirm the 10.10.10.x address
```
Addresses: monitor 10.10.10.5, normal-user 10.10.10.10, target-server 10.10.10.20.

> Note: if `netplan apply` reports "Cannot find unique matching interface", remove the
> installer's MAC-address match from `/etc/netplan/*.yaml` (the `match`, `macaddress` and
> `set-name` lines), then re-apply. See `config/netplan-example.yaml`.

## Step 4 — Target server services
On `target-server`:
```bash
sudo apt install -y nginx     # web service on port 80
sudo adduser testuser         # lab-only account for brute-force testing
```

## Step 5 — Kali attacker
1. Import the Kali `.vbox` image.
2. Network Adapter 2: Internal Network, name `labnet`.
3. Set its lab IP:
   ```bash
   sudo nmcli con add type ethernet ifname eth1 con-name labnet \
        ipv4.method manual ipv4.addresses 10.10.10.66/24
   sudo nmcli con up labnet
   ```

## Step 6 — Verify isolation and capture
- From normal-user: `ping -c 3 10.10.10.20` should succeed.
- On the monitor, confirm it sees traffic between the other two VMs:
  ```bash
  sudo tcpdump -i enp0s8 -n icmp
  ```
  then ping from normal-user to target; the packets should appear on the monitor.
  This confirms promiscuous mode (the mirror port) is working.

## Isolation note
The lab uses an Internal Network, which has no connection to the internet or the host.
All attacks are generated and executed only within this isolated network, against systems
the team owns and controls.
