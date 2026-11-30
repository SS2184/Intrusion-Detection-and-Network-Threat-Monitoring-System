#!/usr/bin/env python3
"""
IDS Monitoring Dashboard — Intrusion Detection and Network Threat Monitoring System
CSCE 5585, Group 1

A small web dashboard that reads the detection engine's alert database (alerts.db)
and shows alerts live in a browser. Uses only the Python standard library — nothing
to install.

Run on the monitor (same folder as alerts.db):
    python3 dashboard.py                 # serve on port 8080
    python3 dashboard.py --port 8080 --db alerts.db

Then view it:
    - From Windows (via port forwarding):  http://127.0.0.1:8080
    - From Kali on the lab network:         http://10.10.10.5:8080
"""
import argparse
import json
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB_FILE = "alerts.db"

PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IDS Monitoring Dashboard</title>
<style>
  :root{
    --bg:#0d1117; --panel:#161b22; --panel2:#1c2330; --border:#30363d;
    --text:#e6edf3; --muted:#8b949e;
    --crit:#f85149; --high:#ff8c42; --med:#d9a528; --low:#58a6ff;
    --ok:#3fb950;
  }
  *{box-sizing:border-box;}
  body{margin:0;background:var(--bg);color:var(--text);
       font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;}
  header{display:flex;align-items:center;justify-content:space-between;
         padding:16px 24px;border-bottom:1px solid var(--border);background:var(--panel);}
  h1{font-size:18px;margin:0;letter-spacing:.3px;}
  h1 .sub{color:var(--muted);font-weight:400;font-size:13px;margin-left:10px;}
  .live{display:flex;align-items:center;gap:8px;font-size:13px;color:var(--muted);}
  .dot{width:9px;height:9px;border-radius:50%;background:var(--ok);
       box-shadow:0 0 0 0 rgba(63,185,80,.6);animation:pulse 1.8s infinite;}
  @keyframes pulse{0%{box-shadow:0 0 0 0 rgba(63,185,80,.6);}
                   70%{box-shadow:0 0 0 7px rgba(63,185,80,0);}100%{box-shadow:0 0 0 0 rgba(63,185,80,0);}}
  main{padding:24px;max-width:1200px;margin:0 auto;}
  .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin-bottom:20px;}
  .card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px 18px;}
  .card .label{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px;}
  .card .num{font-size:30px;font-weight:700;margin-top:6px;}
  .card.crit{border-left:3px solid var(--crit);} .card.crit .num{color:var(--crit);}
  .card.high{border-left:3px solid var(--high);} .card.high .num{color:var(--high);}
  .card.med{border-left:3px solid var(--med);} .card.med .num{color:var(--med);}
  .card.total{border-left:3px solid var(--text);}
  .card.src{border-left:3px solid var(--low);} .card.src .num{color:var(--low);}
  .row{display:grid;grid-template-columns:1fr 2fr;gap:20px;align-items:start;}
  @media(max-width:800px){.row{grid-template-columns:1fr;}}
  .panel{background:var(--panel);border:1px solid var(--border);border-radius:10px;overflow:hidden;}
  .panel h2{font-size:13px;text-transform:uppercase;letter-spacing:.6px;color:var(--muted);
            margin:0;padding:14px 18px;border-bottom:1px solid var(--border);}
  .bars{padding:16px 18px;}
  .bar{margin-bottom:14px;}
  .bar:last-child{margin-bottom:0;}
  .bar .t{display:flex;justify-content:space-between;font-size:13px;margin-bottom:5px;}
  .bar .track{height:8px;background:var(--panel2);border-radius:4px;overflow:hidden;}
  .bar .fill{height:100%;border-radius:4px;transition:width .4s ease;}
  .fill.PORT_SCAN{background:var(--med);} .fill.BRUTE_FORCE{background:var(--crit);}
  .fill.HIGH_VOLUME{background:var(--high);}
  .toolbar{display:flex;gap:10px;padding:12px 18px;border-bottom:1px solid var(--border);align-items:center;}
  .toolbar input{background:var(--panel2);border:1px solid var(--border);color:var(--text);
                 border-radius:6px;padding:7px 10px;font-size:13px;width:220px;}
  .toolbar .count{color:var(--muted);font-size:12px;margin-left:auto;}
  table{width:100%;border-collapse:collapse;font-size:13px;}
  th{text-align:left;color:var(--muted);font-weight:600;font-size:11px;text-transform:uppercase;
     letter-spacing:.5px;padding:10px 14px;border-bottom:1px solid var(--border);position:sticky;top:0;background:var(--panel);}
  td{padding:10px 14px;border-bottom:1px solid var(--border);white-space:nowrap;}
  tr:last-child td{border-bottom:none;}
  .tablewrap{max-height:460px;overflow:auto;}
  .sev{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;letter-spacing:.3px;}
  .sev.CRITICAL{background:rgba(248,81,73,.15);color:var(--crit);}
  .sev.HIGH{background:rgba(255,140,66,.15);color:var(--high);}
  .sev.MEDIUM{background:rgba(217,165,40,.15);color:var(--med);}
  .sev.LOW{background:rgba(88,166,255,.15);color:var(--low);}
  .mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;}
  .ip{color:var(--low);} .details{color:var(--muted);white-space:normal;max-width:360px;}
  .empty{padding:50px;text-align:center;color:var(--muted);}
</style>
</head>
<body>
<header>
  <h1>IDS Monitoring Dashboard <span class="sub">Group 1 · Network Threat Monitoring</span></h1>
  <div class="live"><span class="dot"></span><span id="status">live · updated just now</span></div>
</header>
<main>
  <div class="cards">
    <div class="card total"><div class="label">Total Alerts</div><div class="num" id="c-total">0</div></div>
    <div class="card crit"><div class="label">Critical</div><div class="num" id="c-crit">0</div></div>
    <div class="card high"><div class="label">High</div><div class="num" id="c-high">0</div></div>
    <div class="card med"><div class="label">Medium</div><div class="num" id="c-med">0</div></div>
    <div class="card src"><div class="label">Unique Attackers</div><div class="num" id="c-src">0</div></div>
  </div>
  <div class="row">
    <div class="panel">
      <h2>Alerts by Attack Type</h2>
      <div class="bars" id="bars"><div class="empty">No data yet</div></div>
    </div>
    <div class="panel">
      <div class="toolbar">
        <input id="filter" placeholder="Filter by source IP…" oninput="render()">
        <span class="count" id="shown"></span>
      </div>
      <div class="tablewrap">
        <table>
          <thead><tr><th>Time</th><th>Severity</th><th>Type</th><th>Source</th><th>Destination</th><th>Proto</th><th>Details</th></tr></thead>
          <tbody id="rows"></tbody>
        </table>
      </div>
    </div>
  </div>
</main>
<script>
let DATA={alerts:[],summary:{}};
function fmtTime(ts){const d=new Date(ts*1000);return d.toLocaleTimeString();}
async function load(){
  try{
    const r=await fetch('/api/alerts');DATA=await r.json();
    document.getElementById('status').textContent='live · updated '+new Date().toLocaleTimeString();
    render();
  }catch(e){document.getElementById('status').textContent='connection lost';}
}
function render(){
  const s=DATA.summary||{};
  document.getElementById('c-total').textContent=s.total||0;
  document.getElementById('c-crit').textContent=s.CRITICAL||0;
  document.getElementById('c-high').textContent=s.HIGH||0;
  document.getElementById('c-med').textContent=s.MEDIUM||0;
  document.getElementById('c-src').textContent=s.sources||0;
  // bars
  const types=s.types||{};const max=Math.max(1,...Object.values(types));
  const bars=document.getElementById('bars');
  const keys=Object.keys(types);
  bars.innerHTML = keys.length? keys.map(k=>`
    <div class="bar"><div class="t"><span>${k}</span><span>${types[k]}</span></div>
    <div class="track"><div class="fill ${k}" style="width:${100*types[k]/max}%"></div></div></div>`).join('')
    : '<div class="empty">No data yet</div>';
  // table
  const f=document.getElementById('filter').value.trim();
  const rows=DATA.alerts.filter(a=>!f||a.source_ip.includes(f));
  document.getElementById('shown').textContent=rows.length+' shown';
  const tb=document.getElementById('rows');
  tb.innerHTML = rows.length? rows.map(a=>`
    <tr>
      <td class="mono">${fmtTime(a.timestamp)}</td>
      <td><span class="sev ${a.severity}">${a.severity}</span></td>
      <td>${a.attack_type}</td>
      <td class="mono ip">${a.source_ip}</td>
      <td class="mono ip">${a.destination_ip}</td>
      <td class="mono">${a.protocol}</td>
      <td class="details">${a.details||''}</td>
    </tr>`).join('')
    : '<tr><td colspan="7" class="empty">No alerts yet — run an attack to see detections appear here.</td></tr>';
}
load();setInterval(load,3000);
</script>
</body>
</html>"""


def read_data(db_path):
    if not os.path.exists(db_path):
        return {"alerts": [], "summary": {"total": 0, "types": {}, "sources": 0}}
    db = sqlite3.connect(db_path)
    db.row_factory = sqlite3.Row
    rows = [dict(r) for r in db.execute(
        "SELECT timestamp, attack_type, severity, source_ip, destination_ip, protocol, details "
        "FROM alerts ORDER BY timestamp DESC LIMIT 300")]
    summary = {"total": len(rows), "types": {}, "sources": len({r["source_ip"] for r in rows})}
    for r in rows:
        summary[r["severity"]] = summary.get(r["severity"], 0) + 1
        summary["types"][r["attack_type"]] = summary["types"].get(r["attack_type"], 0) + 1
    db.close()
    return {"alerts": rows, "summary": summary}


def make_handler(db_path):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass  # keep the console quiet

        def _send(self, code, body, ctype):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.startswith("/api/alerts"):
                self._send(200, json.dumps(read_data(db_path)).encode(), "application/json")
            elif self.path in ("/", "/index.html"):
                self._send(200, PAGE.encode(), "text/html; charset=utf-8")
            else:
                self._send(404, b"not found", "text/plain")
    return Handler


def main():
    ap = argparse.ArgumentParser(description="IDS monitoring dashboard")
    ap.add_argument("--db", default=DB_FILE, help="path to the alerts database")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--host", default="0.0.0.0")
    a = ap.parse_args()
    server = ThreadingHTTPServer((a.host, a.port), make_handler(a.db))
    print(f"IDS dashboard serving on http://{a.host}:{a.port}  (reading {a.db})")
    print("From Windows:  http://127.0.0.1:%d   |   From the lab: http://10.10.10.5:%d" % (a.port, a.port))
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
