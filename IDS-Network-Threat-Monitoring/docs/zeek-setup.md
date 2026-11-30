# Zeek Setup — Traffic Capture Layer

Zeek runs on the monitor VM. It captures traffic from the lab network and writes
structured JSON logs that the detection engine reads.

## Install (Ubuntu)
Zeek is installed from the official Zeek package repository (the version is not in
Ubuntu's own repository):
```bash
echo "deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_26.04/ /" \
  | sudo tee /etc/apt/sources.list.d/security:zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_26.04/Release.key \
  | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null
sudo apt update
sudo apt install -y zeek
/opt/zeek/bin/zeek --version
```
(Replace `26.04` with the Ubuntu version in use.)

## Configuration
1. **Capture interface** — point Zeek at the lab adapter. In `/opt/zeek/etc/node.cfg`:
   ```
   interface=enp0s8
   ```
2. **Local network** — in `/opt/zeek/etc/networks.cfg`, add:
   ```
   10.10.10.0/24    Lab network
   ```
3. **JSON logs and VM checksum fix** — in `/opt/zeek/share/zeek/site/local.zeek`, add:
   ```
   @load policy/tuning/json-logs.zeek
   redef ignore_checksums = T;
   ```
   - JSON logs let the detection engine parse records directly.
   - `ignore_checksums` is required inside VMs, where virtual NICs often skip checksums;
     without it Zeek would drop packets and the logs would be empty.

The exact file contents are in the `config/` folder.

## Start / check
```bash
sudo /opt/zeek/bin/zeekctl deploy     # apply config and start
sudo /opt/zeek/bin/zeekctl status     # should say "running"
```

## Logs produced
Written to `/opt/zeek/logs/current/`:
- `conn.log` — one record per connection (source, destination, port, protocol, state)
- `ssh.log` — SSH login attempts and whether they succeeded
- `http.log` — web requests

These are read as root, so the detection engine runs with `sudo`.
