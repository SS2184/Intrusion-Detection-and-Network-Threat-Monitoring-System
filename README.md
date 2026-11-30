# Intrusion Detection and Network Threat Monitoring System

**CSCE 5585 — Network Security · Group 1**

A network intrusion detection system (IDS) that monitors live traffic on an isolated
virtual lab, detects **port scanning**, **brute-force logins**, and **high-volume
(flood) traffic**, stores alerts in a database, and shows them on a live dashboard.

In controlled evaluation the system detected **100%** of 40 launched attacks, with
**0% false positives** and a mean detection latency of **5.1 seconds**.

---

## Team

| Member | Component |
|---|---|
| Sreeja Badri | Network architecture & traffic capture |
| Aryan Kumar | Detection engine |
| Simon Richards | Backend / database |
| Sonia Sonia | Dashboard / visualization & testing |

---

## Architecture

<img width="1596" height="1692" alt="architecture" src="https://github.com/user-attachments/assets/28c66d04-fd61-482a-a946-08dca80afa7f" />



Traffic on an isolated network is copied to a monitor via a mirror (promiscuous) port,
captured by Zeek into JSON logs, analyzed by a Python detection engine, stored in an
SQLite database, and displayed on a web dashboard.

---

## Repository layout

```
.
├── README.md                     This file
├── report/
│   └── IDS_Final_Report.docx     Full project report
├── docs/
│   ├── architecture.png          Architecture diagram
│   ├── lab-setup.md              How the 4-VM lab network was built
│   └── zeek-setup.md             How Zeek was installed and configured
├── config/                       Exact configuration files used
│   ├── netplan-example.yaml      Static lab IP for an Ubuntu VM
│   ├── zeek-node.cfg             Zeek capture interface
│   ├── zeek-networks.cfg         Zeek local network
│   └── zeek-local.zeek           JSON logs + VM checksum setting
├── detection-engine/
│   ├── ids_detection.py          The detection engine
│   └── README.md                 Detection engine details
├── dashboard/
│   └── dashboard.py              Live web dashboard
├── evaluation/
│   ├── run_attacks.sh            Runs 20 scans + 20 brute-force + benign (on Kali)
│   └── analyze_results.py        Computes detection rate, latency, false positives
├── sample-data/
│   └── conn.log.sample           Example Zeek output
└── screenshots/                  Evidence screenshots (see its README)
```

---

## Lab setup (summary)

Four VirtualBox VMs on an isolated Internal Network `labnet` (10.10.10.0/24):

| VM | Role | OS | Lab IP |
|---|---|---|---|
| Normal user | Normal traffic | Ubuntu Server | 10.10.10.10 |
| Target server | HTTP + SSH (victim) | Ubuntu Server | 10.10.10.20 |
| Monitor | Zeek + engine + database + dashboard | Ubuntu Server | 10.10.10.5 |
| Attacker | Nmap, Hydra, hping3 | Kali Linux | 10.10.10.66 |

The monitor's lab adapter runs in **Promiscuous Mode (Allow All)** — the virtual
equivalent of a switch mirror/SPAN port. Full steps: `docs/lab-setup.md` and
`docs/zeek-setup.md`.

---

## How to run

**1. Start Zeek** (on the monitor):
```bash
sudo /opt/zeek/bin/zeekctl deploy
sudo /opt/zeek/bin/zeekctl status      # should say "running"
```

**2. Start the detection engine** (on the monitor):
```bash
sudo python3 ids_detection.py                 # normal use
sudo python3 ids_detection.py --cooldown 10   # testing (repeated attacks each alert)
```

**3. Start the dashboard** (on the monitor, separate window):
```bash
python3 dashboard.py
```
View it at `http://10.10.10.5:8080` (from the lab) or via port forwarding.

**4. Launch attacks** (on Kali):
```bash
nmap -T4 -p 1-100 10.10.10.20                         # port scan
hydra -l testuser -P pass.txt -t 4 ssh://10.10.10.20  # brute force
sudo hping3 -S -p 80 -c 500 -i u2000 10.10.10.20      # high-volume flood
```

**5. Run the formal evaluation:**
```bash
# on the monitor: sudo python3 ids_detection.py --cooldown 10
# on Kali:
./evaluation/run_attacks.sh            # 20 scans + 20 brute-force + benign baseline
# copy attack_log.csv to the monitor, then on the monitor:
python3 evaluation/analyze_results.py  # prints detection rate, latency, false positives
```

Only Python's standard library is required — nothing to install for the engine,
dashboard, or evaluation.

---

## Results

| Metric | Target | Result |
|---|---|---|
| Detection rate (port scan) | ≥ 90% | 100% (20/20) |
| Detection rate (brute force) | ≥ 90% | 100% (20/20) |
| False-positive rate | < 10% | 0% |
| Detection latency | < 10 s | mean 5.1 s, max 6.3 s |

Known limitation: very slow stealth scans (Nmap `-T1`) can evade the time-window
rules. See the report's "Limitations and Future Work".
# Intrusion-Detection-and-Network-Threat-Monitoring-System
