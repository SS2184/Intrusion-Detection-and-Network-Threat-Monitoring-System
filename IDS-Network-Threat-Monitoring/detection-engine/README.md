# Detection Engine — Intrusion Detection and Network Threat Monitoring System

**Course:** CSCE 5585 — Network Security
**Team:** Group 1
**Component:** Detection Engine
**Author:** Aryan Kumar

This is the detection component of a network intrusion detection system (IDS). It reads
network logs produced by Zeek, checks them against detection rules, and raises alerts for
three kinds of attacks: port scanning, brute-force logins, and abnormal traffic volume.

---

## 1. Where this fits in the system

```
Attacker / Users  ->  Lab network (mirror port)  ->  Zeek  ->  [ Detection Engine ]  ->  alerts.db  ->  Dashboard
```

Zeek captures the traffic and writes JSON logs (`conn.log`, `ssh.log`). This engine reads
those logs as they are written, decides whether an attack is happening, and records an
alert. Each alert is printed to the screen, appended to `alerts.jsonl`, and stored in an
SQLite database (`alerts.db`) for the dashboard to read.

---

## 2. Detection rules

| Attack | Method | Input | How it is detected | Severity |
|---|---|---|---|---|
| Port scan (fast) | Signature | `conn.log` | 15+ distinct ports from one source to one host within 10 s | MEDIUM |
| Port scan (slow) | Signature | `conn.log` | 15+ distinct ports within 2 min (catches slower scans) | MEDIUM |
| Brute-force login | Signature | `ssh.log` | 5+ failed SSH logins from one source within 60 s | HIGH |
| Brute-force (fallback) | Signature | `conn.log` | 15+ SSH connections within 60 s when success/failure is unknown | HIGH |
| High traffic volume | Anomaly | `conn.log` | 200+ connections from one source within 10 s | MEDIUM |

All rules use a **sliding time window**: only events from the last N seconds are counted,
and the window moves forward as time passes. Thresholds are defined at the top of
`ids_engine.py` and can be tuned.

Each alert records: timestamp, attack type, severity, source IP, destination IP, protocol,
and a human-readable detail string.

---

## 3. How to run

Requirements: Python 3 (standard library only — no packages to install). Zeek must be
running and writing logs to `/opt/zeek/logs/current`.

```bash
# Normal use: watch live traffic and raise alerts
sudo python3 ids_engine.py

# Testing: lower the per-attack cooldown so repeated scans each alert
sudo python3 ids_engine.py --cooldown 5

# Analyse logs that already exist, then exit
sudo python3 ids_engine.py --once --from-start
```

`sudo` is required because Zeek's logs are readable only by the administrator.

Options:
- `--cooldown N` — seconds before the same attack from the same source alerts again (default 120).
- `--from-start` — also analyse records already in the logs, not just new ones.
- `--once` — analyse what is there and exit, instead of watching continuously.
- `--log-dir PATH` — folder containing Zeek's current logs (default `/opt/zeek/logs/current`).

---

## 4. Example output

```
Detection engine watching /opt/zeek/logs/current (conn.log, ssh.log). Press Ctrl+C to stop.
[22:35:43] MEDIUM PORT_SCAN    10.10.10.66 -> 10.10.10.20 (tcp)  15 distinct ports in 10s (range 18-80, fast scan)
[22:36:01] HIGH   BRUTE_FORCE  10.10.10.66 -> 10.10.10.20 (tcp)  6 failed SSH logins on port 22 in 60s
[22:40:42] MEDIUM HIGH_VOLUME  10.10.10.10 -> 10.10.10.20 (tcp)  200 connections in 10s (limit 200)
[22:49:53] MEDIUM PORT_SCAN    10.10.10.66 -> 10.10.10.20 (tcp)  15 distinct ports in 2min (range 3-53, slow / stealth scan)
```

Alerts are also written to `alerts.jsonl` (one JSON object per line) and `alerts.db`.

---

## 5. Test results

Tested in an isolated 4-VM lab (attacker: Kali 10.10.10.66, target: 10.10.10.20).

| Test | Tool / command | Result | Correct? |
|---|---|---|---|
| Normal web + ping | `curl`, `ping` | No alert | Yes (no false alarm) |
| Port scan (fast) | `nmap -T4 -p 1-100` | PORT_SCAN (fast scan) | Yes |
| Port scan (slow) | `nmap -T2 -p 1-50` | PORT_SCAN (slow / stealth scan) | Yes |
| Brute force | `hydra -l testuser -P pass.txt ssh://...` | BRUTE_FORCE (password cracked) | Yes |
| High volume | 300 rapid connections | HIGH_VOLUME | Yes |
| Slow scan (stealth) | `nmap -T1 -p 1-30` | Not detected | Known limitation |

Measured detection latency on the fast port scan was about 3 seconds (attack start to alert),
well within the project target of under 10 seconds.

---

## 6. Known limitations and future work

- **Very slow (stealth) scans** such as Nmap `-T1` (15-second gaps between probes) can evade
  the time-window rules, because 15 ports never fall inside a single window. This is an
  inherent trade-off of threshold-based detection: a wider window catches slower scans but
  increases memory use and false positives. Documented as future work.
- **The high-volume rule uses a fixed limit.** A learned baseline (average + margin from
  normal traffic) would adapt better to different networks.
- **English-keyword and rule-based** detection only; it does not detect novel attacks outside
  the three categories.

---

## 7. Files

| File | Purpose |
|---|---|
| `ids_engine.py` | The detection engine |
| `alerts.jsonl` | Alerts produced during testing (one JSON object per line) |
| `alerts.db` | SQLite database of alerts (for the dashboard) |
| `README.md` | This file |
