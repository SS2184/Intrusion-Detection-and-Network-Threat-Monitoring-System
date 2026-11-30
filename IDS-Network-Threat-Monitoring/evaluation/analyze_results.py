#!/usr/bin/env python3
"""
Evaluation analyser  -  RUN THIS ON THE MONITOR.
Matches each attack in attack_log.csv to the alert it produced in alerts.jsonl,
then reports detection rate, detection latency, and false-positive rate.

    python3 analyze_results.py --attacks attack_log.csv --alerts alerts.jsonl
"""
import argparse
import csv
import json
import statistics

EXPECT = {"portscan": "PORT_SCAN", "bruteforce": "BRUTE_FORCE"}
MAX_WAIT = {"portscan": 13.0, "bruteforce": 18.0}  # smaller than the gap between attacks
SKEW_TOL = 3.0            # allow for small clock differences between the VMs
LATENCY_TARGET = 10.0     # the project's target, in seconds


def load_attacks(path):
    attacks, benign = [], [None, None]
    with open(path) as f:
        for r in csv.DictReader(f):
            if r["phase"] == "benign":
                if r["type"] == "start":
                    benign[0] = float(r["start_epoch"])
                elif r["type"] == "end":
                    benign[1] = float(r["start_epoch"])
            else:
                attacks.append({"id": r["id"], "phase": r["phase"],
                                "start": float(r["start_epoch"]), "detail": r.get("detail", "")})
    attacks.sort(key=lambda a: a["start"])
    return attacks, benign


def load_alerts(path):
    alerts = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                d = json.loads(line)
                d["_used"] = False
                alerts.append(d)
    alerts.sort(key=lambda d: d["timestamp"])
    return alerts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--attacks", default="attack_log.csv")
    ap.add_argument("--alerts", default="alerts.jsonl")
    ap.add_argument("--out", default="evaluation_results.csv")
    a = ap.parse_args()

    attacks, benign = load_attacks(a.attacks)
    alerts = load_alerts(a.alerts)
    per = {"portscan": {"total": 0, "detected": 0, "lat": []},
           "bruteforce": {"total": 0, "detected": 0, "lat": []}}
    rows = []

    for atk in attacks:
        exp = EXPECT[atk["phase"]]
        per[atk["phase"]]["total"] += 1
        match = None
        for d in alerts:
            if d["_used"] or d["attack_type"] != exp:
                continue
            dt = d["timestamp"] - atk["start"]
            if -SKEW_TOL <= dt <= MAX_WAIT[atk["phase"]]:
                match = d
                break
        if match:
            match["_used"] = True
            lat = max(0.0, match["timestamp"] - atk["start"])
            per[atk["phase"]]["detected"] += 1
            per[atk["phase"]]["lat"].append(lat)
            rows.append([atk["id"], atk["phase"], atk["detail"], "DETECTED", f"{lat:.2f}"])
        else:
            rows.append([atk["id"], atk["phase"], atk["detail"], "MISSED", ""])

    fps = [d for d in alerts if benign[0] and benign[1] and benign[0] <= d["timestamp"] <= benign[1]]
    total_alerts = len(alerts)

    with open(a.out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "type", "detail", "result", "latency_s"])
        w.writerows(rows)

    print("=" * 62)
    print("  DETECTION ENGINE — EVALUATION RESULTS")
    print("=" * 62)
    for k in ("portscan", "bruteforce"):
        p = per[k]
        rate = 100 * p["detected"] / p["total"] if p["total"] else 0
        print(f"\n{k.upper()}  ({EXPECT[k]})")
        print(f"  Detection rate:   {p['detected']}/{p['total']}  =  {rate:.1f}%")
        if p["lat"]:
            under = 100 * sum(1 for x in p["lat"] if x < LATENCY_TARGET) / len(p["lat"])
            print(f"  Detection latency: min {min(p['lat']):.2f}s  "
                  f"mean {statistics.mean(p['lat']):.2f}s  max {max(p['lat']):.2f}s")
            print(f"  Within {LATENCY_TARGET:.0f}s target: {under:.0f}%")

    print("\nFALSE POSITIVES")
    fpr = 100 * len(fps) / total_alerts if total_alerts else 0
    print(f"  Alerts during benign traffic: {len(fps)}")
    print(f"  False-positive rate: {len(fps)}/{total_alerts} = {fpr:.1f}%")

    all_lat = per["portscan"]["lat"] + per["bruteforce"]["lat"]
    if all_lat:
        print(f"\nOVERALL mean detection latency: {statistics.mean(all_lat):.2f}s")
    print(f"\nPer-attack detail saved to {a.out}")
    print("=" * 62)


if __name__ == "__main__":
    main()
