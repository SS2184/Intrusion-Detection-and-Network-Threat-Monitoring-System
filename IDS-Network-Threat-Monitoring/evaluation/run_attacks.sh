#!/bin/bash
# Evaluation attack runner  -  RUN THIS ON KALI (the attacker)
# Launches 20 port scans + 20 brute-force runs + a benign baseline, and records
# the start time of each attack to attack_log.csv.
#
# Before running:
#   * pass.txt must exist here (same list used for the Hydra tests)
#   * on the MONITOR, start the engine with a low cooldown so every attack alerts:
#         sudo python3 ids_engine.py --cooldown 10
set -u
TARGET=${1:-10.10.10.20}
LOG=attack_log.csv
echo "id,phase,type,start_epoch,detail" > "$LOG"
TEMPLATES=(-T3 -T4 -T5)

echo "[*] Phase 1: 20 port scans  (~6 minutes)"
for i in $(seq 1 20); do
  tmpl=${TEMPLATES[$(( (i-1) % 3 ))]}
  start=$(date +%s.%N)
  echo "$i,portscan,nmap,$start,$tmpl ports1-100" >> "$LOG"
  nmap $tmpl -p 1-100 "$TARGET" >/dev/null 2>&1
  echo "    port scan $i/20 ($tmpl) done"
  sleep 15
done

echo "[*] Phase 2: 20 brute-force runs  (~9 minutes)"
for i in $(seq 1 20); do
  start=$(date +%s.%N)
  echo "$i,bruteforce,hydra,$start,ssh" >> "$LOG"
  hydra -l testuser -P pass.txt -t 4 ssh://"$TARGET" >/dev/null 2>&1
  echo "    brute force $i/20 done"
  sleep 20
done

echo "[*] Phase 3: benign baseline, 90s  (should raise NO alerts)"
bs=$(date +%s.%N); echo "0,benign,start,$bs,baseline" >> "$LOG"
for i in $(seq 1 45); do
  curl -s -o /dev/null "http://$TARGET"
  ping -c1 -W1 "$TARGET" >/dev/null 2>&1
  sleep 2
done
be=$(date +%s.%N); echo "0,benign,end,$be,baseline" >> "$LOG"

echo "[*] Done. attack_log.csv written."
echo "    Copy it to the monitor and run:  python3 analyze_results.py"
