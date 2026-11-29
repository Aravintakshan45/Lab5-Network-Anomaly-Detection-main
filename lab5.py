import json
import os
import webbrowser
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).parent
now = datetime.now(timezone.utc).isoformat()

scenarios = [
    {
        "id": 1,
        "attack": "SSH Brute Force",
        "source": "192.168.1.105",
        "destination": "192.168.1.10",
        "severity": "CRITICAL",
        "rule": "Multiple failed SSH login attempts",
        "description": "Repeated authentication failures indicate a possible password guessing attack.",
        "mitre": "T1110",
        "count": 25
    },
    {
        "id": 2,
        "attack": "Port Scanning",
        "source": "192.168.1.110",
        "destination": "192.168.1.10",
        "severity": "HIGH",
        "rule": "Connection attempts to multiple ports",
        "description": "A host attempts to discover exposed network services.",
        "mitre": "T1046",
        "count": 18
    },
    {
        "id": 3,
        "attack": "SQL Injection",
        "source": "192.168.1.120",
        "destination": "192.168.1.20",
        "severity": "CRITICAL",
        "rule": "Suspicious SQL injection pattern in HTTP request",
        "description": "A web request contains a simulated SQL injection payload.",
        "mitre": "T1190",
        "count": 3
    },
    {
        "id": 4,
        "attack": "Privilege Escalation",
        "source": "192.168.1.130",
        "destination": "192.168.1.10",
        "severity": "HIGH",
        "rule": "Suspicious administrator privilege activity",
        "description": "An account attempts an unauthorized privileged operation.",
        "mitre": "T1068",
        "count": 2
    },
    {
        "id": 5,
        "attack": "File Integrity Violation",
        "source": "192.168.1.140",
        "destination": "192.168.1.10",
        "severity": "HIGH",
        "rule": "Protected file modification detected",
        "description": "A monitored configuration file has been modified.",
        "mitre": "T1565.001",
        "count": 1
    }
]

events = []
for item in scenarios:
    event = {
        **item,
        "timestamp": now,
        "status": "DETECTED",
        "environment": "SIMULATED LAB EVENT"
    }
    events.append(event)

with open(BASE / "security_events.jsonl", "w", encoding="utf-8") as f:
    for event in events:
        f.write(json.dumps(event) + "\n")

data = json.dumps(events)

html = """<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>Network Security Monitoring Dashboard</title>
<style>
body{font-family:Arial;background:#101827;color:#eef2ff;margin:0;padding:30px}
h1{color:#60a5fa}
.note{background:#713f12;padding:14px;border-radius:8px;color:#fef3c7}
.cards{display:flex;gap:15px;flex-wrap:wrap;margin:25px 0}
.card{background:#1e293b;padding:22px;border-radius:10px;min-width:150px;flex:1}
.number{font-size:32px;font-weight:bold;color:#60a5fa}
table{width:100%;border-collapse:collapse;background:#1e293b}
th,td{padding:14px;text-align:left;border-bottom:1px solid #475569}
th{background:#334155}
.CRITICAL{color:#fb7185;font-weight:bold}
.HIGH{color:#fbbf24;font-weight:bold}
footer{margin-top:30px;color:#94a3b8}
</style>
</head>
<body>
<h1>Network Anomaly Detection & Log Management</h1>
<div class="note"><b>DEMONSTRATION MODE:</b> All five events below are simulated.
They demonstrate detection rules, not real attacks or live IDS alerts.</div>
<div class="cards">
<div class="card">Total detected scenarios<div class="number" id="total">0</div></div>
<div class="card">Critical alerts<div class="number" id="critical">0</div></div>
<div class="card">High alerts<div class="number" id="high">0</div></div>
<div class="card">Detection status<div class="number">ACTIVE</div></div>
</div>
<h2>Security Event Log</h2>
<table>
<thead><tr><th>Attack</th><th>Source IP</th><th>Destination IP</th>
<th>Severity</th><th>Detection rule</th><th>MITRE ID</th></tr></thead>
<tbody id="events"></tbody>
</table>
<h2>Detection Analysis</h2>
<div id="analysis"></div>
<footer>Lab 5 | Network Security Monitoring | Prototype v1.0</footer>
<script>
const events = EVENT_DATA;
document.getElementById("total").textContent=events.length;
document.getElementById("critical").textContent=
events.filter(e=>e.severity==="CRITICAL").length;
document.getElementById("high").textContent=
events.filter(e=>e.severity==="HIGH").length;
document.getElementById("events").innerHTML=events.map(e=>
`<tr><td>${e.attack}</td><td>${e.source}</td><td>${e.destination}</td>
<td class="${e.severity}">${e.severity}</td><td>${e.rule}</td><td>${e.mitre}</td></tr>`
).join("");
document.getElementById("analysis").innerHTML=events.map(e=>
`<div class="card"><b>${e.attack}</b><p>${e.description}</p>
<p>Evidence count: ${e.count}</p><p>MITRE ATT&CK: ${e.mitre}</p></div>`
).join("");
</script>
</body>
</html>"""

html = html.replace("EVENT_DATA", data)
(BASE / "dashboard.html").write_text(html, encoding="utf-8")

print("==========================================")
print(" LAB 5 - SECURITY MONITORING PROTOTYPE")
print("==========================================")
print("Detection scenarios:", len(events))
for event in events:
    print("[ALERT]", event["severity"], "-", event["attack"])
print("\nLogs saved: security_events.jsonl")
print("Dashboard saved: dashboard.html")
print("Opening dashboard...")
webbrowser.open((BASE / "dashboard.html").as_uri())
