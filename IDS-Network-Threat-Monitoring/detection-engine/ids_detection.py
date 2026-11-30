#!/usr/bin/env python3
"""
Intrusion Detection and Network Threat Monitoring System - Detection Engine
CSCE 5585, Group 1

Reads Zeek's JSON logs live (conn.log and ssh.log), checks every new record
against three detection rules, and records an alert when an attack is found.

  Rule              Method            Input        Severity
  PORT_SCAN         signature-based   conn.log     MEDIUM
  BRUTE_FORCE       signature-based   ssh.log      HIGH
                    (fallback)        conn.log     HIGH
  HIGH_VOLUME       anomaly-based     conn.log     MEDIUM

Alerts are printed, appended to alerts.jsonl (one JSON object per line) and
saved in an SQLite database (alerts.db) for the dashboard.

Run on the monitor VM (Zeek's logs can only be read as root):
    sudo python3 ids_engine.py               # watch live traffic
    sudo python3 ids_engine.py --from-start  # also analyse what is already in the logs
"""
import argparse
import json
import os
import sqlite3
import time
from collections import defaultdict, deque
from dataclasses import dataclass, asdict

# ---------- PART 1: settings (tune these during testing) ----------
PORT_SCAN_PORTS = 15        # distinct ports from one source to one host ...
PORT_SCAN_WINDOW = 10       # ... within this many seconds (fast scan)
SLOW_SCAN_PORTS = 15        # distinct ports from one source to one host ...
SLOW_SCAN_WINDOW = 120      # ... within this many seconds (slow scan: 2 min).
                            # Catches Nmap -T2 (sub-second gaps); still misses -T1
                            # (15 s gaps => 15 ports take ~3.5 min), kept as a known limitation.

BRUTE_FORCE_FAILS = 5       # failed SSH logins from one source to one server ...
BRUTE_FORCE_WINDOW = 60     # ... within this many seconds
SSH_CONN_LIMIT = 15         # fallback: SSH connections from one source ...
SSH_CONN_WINDOW = 60        # ... within this many seconds (if Zeek can't tell success/failure)

VOLUME_CONNECTIONS = 200    # connections from one source ...
VOLUME_WINDOW = 10          # ... within this many seconds

ALERT_COOLDOWN = 120        # don't repeat the same alert for the same attacker within this many seconds
                            # (set low with --cooldown while testing so repeated scans each alert)

LOG_DIR = "/opt/zeek/logs/current"
ALERT_FILE = "alerts.jsonl"
DB_FILE = "alerts.db"


# ---------- PART 2: the alert record ----------
@dataclass
class Alert:
    timestamp: float
    attack_type: str
    severity: str
    source_ip: str
    destination_ip: str
    protocol: str
    details: str

    def to_dict(self):
        return asdict(self)


# ---------- PART 3: convert a Zeek record into one common event ----------
def normalize(record, log_name):
    """Map Zeek's field names to ours. Returns None for records we don't use."""
    try:
        event = {
            "log": log_name,
            "ts": float(record["ts"]),
            "src_ip": record["id.orig_h"],
            "dst_ip": record["id.resp_h"],
            "dst_port": int(record["id.resp_p"]),
            "protocol": record.get("proto", "tcp"),
        }
    except (KeyError, TypeError, ValueError):
        return None
    if log_name == "ssh":
        # auth_success: true / false, or missing when Zeek could not tell
        event["auth_success"] = record.get("auth_success")
        event["auth_attempts"] = int(record.get("auth_attempts") or 1)
    return event


# ---------- PART 4: the detection rules ----------
class Detector:
    def __init__(self, cooldown=ALERT_COOLDOWN):
        self.cooldown = cooldown
        # Each key keeps only the events inside its time window (a sliding window)
        self.scan = defaultdict(deque)        # (src, dst) -> (ts, port)  fast window
        self.scan_slow = defaultdict(deque)   # (src, dst) -> (ts, port)  slow window
        self.ssh_fail = defaultdict(deque)    # (src, dst, port) -> (ts, attempts)
        self.ssh_conn = defaultdict(deque)    # (src, dst) -> ts
        self.volume = defaultdict(deque)      # src -> ts
        self.last_alert = {}                  # (type, src, dst) -> ts of last alert

    @staticmethod
    def _slide(window, now, seconds):
        """Drop entries older than the window. Entries are tuples or floats."""
        while window and now - (window[0][0] if isinstance(window[0], tuple) else window[0]) > seconds:
            window.popleft()

    def _raise(self, ts, attack_type, severity, src, dst, proto, details):
        key = (attack_type, src, dst)
        if ts - self.last_alert.get(key, float("-inf")) < self.cooldown:
            return None                       # same attack already reported recently
        self.last_alert[key] = ts
        return Alert(ts, attack_type, severity, src, dst, proto, details)

    def process(self, e):
        alerts = []
        if e["log"] == "conn":
            alerts += self.port_scan(e)
            alerts += self.high_volume(e)
            alerts += self.ssh_connection_rate(e)
        elif e["log"] == "ssh":
            alerts += self.brute_force(e)
        return [a for a in alerts if a]

    # Rule 1 - Port scan (signature-based): a fast window and a slow window
    def port_scan(self, e):
        alerts = []
        key = (e["src_ip"], e["dst_ip"])
        # Fast scan: many ports in a few seconds (catches T3-T5)
        wf = self.scan[key]
        wf.append((e["ts"], e["dst_port"]))
        self._slide(wf, e["ts"], PORT_SCAN_WINDOW)
        pf = {p for _, p in wf}
        if len(pf) >= PORT_SCAN_PORTS:
            alerts.append(self._raise(e["ts"], "PORT_SCAN", "MEDIUM", e["src_ip"], e["dst_ip"], e["protocol"],
                                      f"{len(pf)} distinct ports in {PORT_SCAN_WINDOW}s "
                                      f"(range {min(pf)}-{max(pf)}, fast scan)"))
        # Slow scan: the same number of ports spread over a long window (catches T1-T2)
        ws = self.scan_slow[key]
        ws.append((e["ts"], e["dst_port"]))
        self._slide(ws, e["ts"], SLOW_SCAN_WINDOW)
        ps = {p for _, p in ws}
        if len(ps) >= SLOW_SCAN_PORTS:
            alerts.append(self._raise(e["ts"], "PORT_SCAN", "MEDIUM", e["src_ip"], e["dst_ip"], e["protocol"],
                                      f"{len(ps)} distinct ports in {SLOW_SCAN_WINDOW // 60}min "
                                      f"(range {min(ps)}-{max(ps)}, slow / stealth scan)"))
        return alerts

    # Rule 2 - SSH brute force (signature-based), from ssh.log
    def brute_force(self, e):
        if e["auth_success"] is not False:
            return []
        w = self.ssh_fail[(e["src_ip"], e["dst_ip"], e["dst_port"])]
        w.append((e["ts"], e["auth_attempts"]))
        self._slide(w, e["ts"], BRUTE_FORCE_WINDOW)
        fails = sum(n for _, n in w)
        if fails >= BRUTE_FORCE_FAILS:
            return [self._raise(e["ts"], "BRUTE_FORCE", "HIGH", e["src_ip"], e["dst_ip"], e["protocol"],
                                f"{fails} failed SSH logins on port {e['dst_port']} in {BRUTE_FORCE_WINDOW}s")]
        return []

    # Rule 2b - SSH brute force fallback, from conn.log
    def ssh_connection_rate(self, e):
        if e["dst_port"] != 22:
            return []
        w = self.ssh_conn[(e["src_ip"], e["dst_ip"])]
        w.append(e["ts"])
        self._slide(w, e["ts"], SSH_CONN_WINDOW)
        if len(w) >= SSH_CONN_LIMIT:
            return [self._raise(e["ts"], "BRUTE_FORCE", "HIGH", e["src_ip"], e["dst_ip"], e["protocol"],
                                f"{len(w)} SSH connections in {SSH_CONN_WINDOW}s (connection-rate rule)")]
        return []

    # Rule 3 - High traffic volume (anomaly-based, fixed baseline for now)
    def high_volume(self, e):
        w = self.volume[e["src_ip"]]
        w.append(e["ts"])
        self._slide(w, e["ts"], VOLUME_WINDOW)
        if len(w) >= VOLUME_CONNECTIONS:
            return [self._raise(e["ts"], "HIGH_VOLUME", "MEDIUM", e["src_ip"], e["dst_ip"], e["protocol"],
                                f"{len(w)} connections in {VOLUME_WINDOW}s (limit {VOLUME_CONNECTIONS})")]
        return []


# ---------- PART 5: reading Zeek's logs as they grow ----------
class LogFollower:
    """Like 'tail -f': returns new complete lines; reopens the file when Zeek rotates it."""

    def __init__(self, path, from_start):
        self.path, self.from_start = path, from_start
        self.f, self.inode, self.partial = None, None, ""

    def _open(self):
        try:
            self.f = open(self.path, "r")
        except FileNotFoundError:
            self.f = None
            self.from_start = True            # file appears later: read it from its first line
            return
        self.inode = os.fstat(self.f.fileno()).st_ino
        if not self.from_start:
            self.f.seek(0, os.SEEK_END)       # only new records
        self.from_start = True                # after a rotation, read the new file from its start

    def read_lines(self):
        if self.f is None:
            self._open()
            if self.f is None:
                return []
        try:                                  # did Zeek rotate (move) the log file?
            st = os.stat(self.path)
            if st.st_ino != self.inode or st.st_size < self.f.tell():
                rest = self.f.read()
                self.f.close()
                self.f = None
                return self._split(rest) + self.read_lines()
        except FileNotFoundError:
            return []
        return self._split(self.f.read())

    def _split(self, data):
        data = self.partial + data
        lines = data.split("\n")
        self.partial = lines.pop()            # last piece may be an unfinished line
        return [l for l in lines if l.strip()]


# ---------- PART 6: saving alerts ----------
def open_db(path):
    db = sqlite3.connect(path)
    db.execute("""CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL, attack_type TEXT, severity TEXT,
                    source_ip TEXT, destination_ip TEXT, protocol TEXT, details TEXT)""")
    return db


def save(alert, db, alert_file):
    d = alert.to_dict()
    with open(alert_file, "a") as f:
        f.write(json.dumps(d) + "\n")
    db.execute("INSERT INTO alerts (timestamp, attack_type, severity, source_ip, destination_ip, protocol, details) "
               "VALUES (:timestamp, :attack_type, :severity, :source_ip, :destination_ip, :protocol, :details)", d)
    db.commit()


COLOURS = {"HIGH": "\033[91m", "MEDIUM": "\033[93m"}


def show(alert):
    t = time.strftime("%H:%M:%S", time.localtime(alert.timestamp))
    c = COLOURS.get(alert.severity, "")
    print(f"{c}[{t}] {alert.severity:<6} {alert.attack_type:<12} {alert.source_ip} -> "
          f"{alert.destination_ip} ({alert.protocol})  {alert.details}\033[0m", flush=True)


# ---------- PART 7: main loop ----------
def main():
    ap = argparse.ArgumentParser(description="IDS detection engine for Zeek JSON logs")
    ap.add_argument("--log-dir", default=LOG_DIR, help="folder with Zeek's current logs")
    ap.add_argument("--from-start", action="store_true", help="also analyse records already in the logs")
    ap.add_argument("--once", action="store_true", help="analyse what is there, then exit (no live watching)")
    ap.add_argument("--cooldown", type=float, default=ALERT_COOLDOWN,
                    help="seconds before the same attack from the same source alerts again")
    ap.add_argument("--alerts", default=ALERT_FILE)
    ap.add_argument("--db", default=DB_FILE)
    args = ap.parse_args()

    followers = {name: LogFollower(os.path.join(args.log_dir, f"{name}.log"), args.from_start or args.once)
                 for name in ("conn", "ssh")}
    detector, db = Detector(cooldown=args.cooldown), open_db(args.db)
    stats = {"events": 0, "alerts": 0}
    print(f"Detection engine watching {args.log_dir} (conn.log, ssh.log). Press Ctrl+C to stop.", flush=True)

    try:
        while True:
            events = []
            for name, fol in followers.items():
                for line in fol.read_lines():
                    try:
                        e = normalize(json.loads(line), name)
                    except json.JSONDecodeError:
                        continue
                    if e:
                        events.append(e)
            events.sort(key=lambda e: e["ts"])   # process both logs in time order
            for e in events:
                stats["events"] += 1
                for alert in detector.process(e):
                    stats["alerts"] += 1
                    show(alert)
                    save(alert, db, args.alerts)
            if args.once:
                break
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    print(f"\nStopped. {stats['events']} events analysed, {stats['alerts']} alerts raised.")


if __name__ == "__main__":
    main()
