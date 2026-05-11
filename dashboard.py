"""
IoT Security Dashboard — Flask Web App
Features:
  - Live device scanning
  - Scan history (every scan saved to logs/)
  - Download scan report as .txt
Run with: python3 dashboard.py
Open:     http://127.0.0.1:5000
"""

import sys
import os
import json
import io
import threading
from datetime import datetime
from flask import Flask, jsonify, render_template_string, send_file

sys.path.insert(0, os.path.dirname(__file__))
from scanner.vulnerability_scanner import DeviceScanner

app = Flask(__name__)

TARGETS = [
    ("127.0.0.1", 9001),
    ("127.0.0.1", 9002),
    ("127.0.0.1", 9003),
    ("127.0.0.1", 9004),
]

scan_results   = []
scan_history   = []   # list of {timestamp, results}
scan_running   = False
last_scan_time = None

os.makedirs("logs", exist_ok=True)


# Scanner

def run_silent_scan():
    global scan_results, scan_running, last_scan_time, scan_history
    scan_running = True
    results = []
    for host, port in TARGETS:
        scanner   = DeviceScanner(host, port)
        old_stdout = sys.stdout
        sys.stdout = io.StringIO()
        result    = scanner.run()
        sys.stdout = old_stdout
        results.append(result)

    ts             = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    scan_results   = results
    last_scan_time = ts
    scan_running   = False

    # Save to history
    entry = {"timestamp": ts, "results": results}
    scan_history.append(entry)

    # Persist to disk
    save_scan_to_disk(ts, results)


def save_scan_to_disk(ts: str, results: list):
    safe_ts  = ts.replace(":", "-").replace(" ", "_")
    filepath = f"logs/scan_{safe_ts}.json"
    with open(filepath, "w") as f:
        json.dump({"timestamp": ts, "results": results}, f, indent=2)

    # Also load any existing scans on first run
    load_history_from_disk()


def load_history_from_disk():
    global scan_history
    scan_history = []
    for fname in sorted(os.listdir("logs")):
        if fname.startswith("scan_") and fname.endswith(".json"):
            try:
                with open(f"logs/{fname}") as f:
                    scan_history.append(json.load(f))
            except Exception:
                pass


def generate_report_text(entry: dict) -> str:
    ts      = entry.get("timestamp", "Unknown")
    results = entry.get("results", [])
    lines   = []
    lines.append("=" * 55)
    lines.append("  IoT Security Vulnerability Scan Report")
    lines.append(f"  Generated : {ts}")
    lines.append("=" * 55)

    high_total = sum(1 for r in results for f in r.get("findings", []) if f[0] == "HIGH")
    avg_score  = round(sum(r.get("score", 0) for r in results) / max(len(results), 1))
    lines.append(f"\n  Devices Scanned : {len(results)}")
    lines.append(f"  HIGH Findings   : {high_total}")
    lines.append(f"  Avg Score       : {avg_score}/100")

    for r in results:
        lines.append("\n" + "-" * 55)
        lines.append(f"  Device    : {r.get('device_id','?')} ({r.get('device_type','?')})")
        lines.append(f"  Address   : {r.get('host','?')}:{r.get('port','?')}")
        lines.append(f"  Score     : {r.get('score', 0)}/100")
        lines.append(f"  Risk      : {r.get('risk_level','?')}")
        lines.append("  Findings  :")
        for sev, msg in r.get("findings", []):
            lines.append(f"    [{sev}] {msg}")

    lines.append("\n" + "=" * 55)
    lines.append("  End of Report")
    lines.append("=" * 55)
    return "\n".join(lines)


# Load any existing history on startup
load_history_from_disk()


# Routes

@app.route("/")
def index():
    return render_template_string(HTML_TEMPLATE)

@app.route("/api/scan", methods=["POST"])
def trigger_scan():
    if scan_running:
        return jsonify({"status": "already_running"})
    t = threading.Thread(target=run_silent_scan, daemon=True)
    t.start()
    return jsonify({"status": "started"})

@app.route("/api/results")
def get_results():
    return jsonify({
        "running":   scan_running,
        "last_scan": last_scan_time,
        "results":   scan_results,
    })

@app.route("/api/history")
def get_history():
    return jsonify([
        {"timestamp": e["timestamp"], "device_count": len(e["results"]),
         "high_count": sum(1 for r in e["results"] for f in r.get("findings",[]) if f[0]=="HIGH"),
         "avg_score":  round(sum(r.get("score",0) for r in e["results"]) / max(len(e["results"]),1))}
        for e in scan_history
    ])

@app.route("/api/history/<int:index>")
def get_history_entry(index):
    if 0 <= index < len(scan_history):
        return jsonify(scan_history[index])
    return jsonify({"error": "Not found"}), 404

@app.route("/api/report/<int:index>")
def download_report(index):
    if 0 <= index < len(scan_history):
        entry   = scan_history[index]
        content = generate_report_text(entry)
        buf     = io.BytesIO(content.encode())
        buf.seek(0)
        safe_ts  = entry["timestamp"].replace(":", "-").replace(" ", "_")
        filename = f"iot_scan_report_{safe_ts}.txt"
        return send_file(buf, mimetype="text/plain",
                         as_attachment=True, download_name=filename)
    return jsonify({"error": "Not found"}), 404


# HTML

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <title>IoT Security Dashboard</title>
  <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: 'Segoe UI', sans-serif; background: #0d1117; color: #c9d1d9; }

    header {
      background: #161b22; border-bottom: 1px solid #30363d;
      padding: 16px 32px; display: flex; justify-content: space-between; align-items: center;
    }
    header h1 { font-size: 1.2rem; color: #58a6ff; }
    header span { font-size: 0.8rem; color: #8b949e; }

    .tabs {
      display: flex; gap: 0; border-bottom: 1px solid #30363d;
      background: #161b22; padding: 0 32px;
    }
    .tab {
      padding: 12px 24px; cursor: pointer; font-size: 0.9rem;
      color: #8b949e; border-bottom: 2px solid transparent;
      transition: all 0.2s;
    }
    .tab.active { color: #58a6ff; border-bottom-color: #58a6ff; }
    .tab:hover  { color: #c9d1d9; }

    .page { display: none; }
    .page.active { display: block; }

    .container { max-width: 1200px; margin: 0 auto; padding: 28px 24px; }

    .scan-bar { display: flex; align-items: center; gap: 16px; margin-bottom: 28px; }

    button.primary {
      background: #238636; color: #fff; border: none;
      padding: 10px 24px; border-radius: 6px; font-size: 0.9rem;
      cursor: pointer; transition: background 0.2s;
    }
    button.primary:hover    { background: #2ea043; }
    button.primary:disabled { background: #444; cursor: not-allowed; }

    button.secondary {
      background: #21262d; color: #c9d1d9; border: 1px solid #30363d;
      padding: 8px 18px; border-radius: 6px; font-size: 0.85rem;
      cursor: pointer; transition: background 0.2s;
    }
    button.secondary:hover { background: #30363d; }

    #scanStatus { font-size: 0.85rem; color: #8b949e; }

    .summary {
      display: grid; grid-template-columns: repeat(4,1fr);
      gap: 14px; margin-bottom: 28px;
    }
    .stat {
      background: #161b22; border: 1px solid #30363d;
      border-radius: 8px; padding: 16px; text-align: center;
    }
    .stat .val { font-size: 2rem; font-weight: bold; color: #58a6ff; }
    .stat .lbl { font-size: 0.75rem; color: #8b949e; margin-top: 4px; }

    .cards {
      display: grid; grid-template-columns: repeat(auto-fill, minmax(260px,1fr));
      gap: 18px; margin-bottom: 32px;
    }
    .card {
      background: #161b22; border: 1px solid #30363d;
      border-radius: 10px; padding: 20px;
    }
    .card.HIGH   { border-left: 4px solid #f85149; }
    .card.MEDIUM { border-left: 4px solid #e3b341; }
    .card.LOW    { border-left: 4px solid #3fb950; }

    .card-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
    .card-header h3 { font-size: 1rem; color: #e6edf3; }

    .badge { font-size: 0.72rem; font-weight: bold; padding: 3px 10px; border-radius: 20px; }
    .badge.HIGH   { background:#f8514920; color:#f85149; border:1px solid #f85149; }
    .badge.MEDIUM { background:#e3b34120; color:#e3b341; border:1px solid #e3b341; }
    .badge.LOW    { background:#3fb95020; color:#3fb950; border:1px solid #3fb950; }

    .score-row { display: flex; align-items: center; gap: 12px; margin-bottom: 10px; }
    .score-num { font-size: 2rem; font-weight: bold; min-width: 56px; }
    .score-num.HIGH   { color: #f85149; }
    .score-num.MEDIUM { color: #e3b341; }
    .score-num.LOW    { color: #3fb950; }

    .progress-bar { flex: 1; height: 8px; background: #21262d; border-radius: 4px; overflow: hidden; }
    .progress-fill { height: 100%; border-radius: 4px; transition: width 0.6s; }
    .progress-fill.HIGH   { background: #f85149; }
    .progress-fill.MEDIUM { background: #e3b341; }
    .progress-fill.LOW    { background: #3fb950; }

    .device-type { font-size: 0.78rem; color: #8b949e; margin-bottom: 8px; }

    .findings-list { list-style: none; margin-top: 6px; }
    .findings-list li {
      font-size: 0.75rem; padding: 3px 0;
      border-bottom: 1px solid #21262d; display: flex; gap: 6px;
    }
    .findings-list li:last-child { border-bottom: none; }

    .dot { width: 8px; height: 8px; border-radius: 50%; margin-top: 4px; flex-shrink: 0; }
    .dot.HIGH   { background: #f85149; }
    .dot.MEDIUM { background: #e3b341; }
    .dot.LOW    { background: #3fb950; }
    .dot.INFO   { background: #58a6ff; }

    .charts { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; margin-bottom: 32px; }
    .chart-box { background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 20px; }
    .chart-box h2 { font-size: 0.85rem; color: #8b949e; margin-bottom: 16px; text-transform: uppercase; letter-spacing: 1px; }

    /* History tab */
    .history-table { width: 100%; border-collapse: collapse; margin-top: 8px; }
    .history-table th {
      text-align: left; padding: 10px 14px; font-size: 0.8rem;
      color: #8b949e; border-bottom: 1px solid #30363d; text-transform: uppercase;
    }
    .history-table td { padding: 12px 14px; font-size: 0.85rem; border-bottom: 1px solid #21262d; }
    .history-table tr:hover td { background: #161b22; }
    .history-table tr:last-child td { border-bottom: none; }

    .empty { text-align: center; padding: 60px; color: #8b949e; }
    .empty h2 { font-size: 1rem; margin-bottom: 8px; }

    @media (max-width: 700px) {
      .charts { grid-template-columns: 1fr; }
      .summary { grid-template-columns: repeat(2,1fr); }
    }
  </style>
</head>
<body>

<header>
  <h1>🔐 IoT Security Dashboard</h1>
  <span id="lastScan">No scan yet</span>
</header>

<div class="tabs">
  <div class="tab active" onclick="showTab('live')">Live Scan</div>
  <div class="tab" onclick="showTab('history')">Scan History</div>
</div>

<!-- LIVE SCAN PAGE -->
<div id="page-live" class="page active">
  <div class="container">
    <div class="scan-bar">
      <button class="primary" id="scanBtn" onclick="triggerScan()">▶ Run Scan</button>
      <span id="scanStatus">Click to scan all devices</span>
    </div>

    <div id="emptyState" class="empty">
      <h2>No scan data yet</h2>
      <p>Click "Run Scan" to analyse all IoT devices</p>
    </div>

    <div id="mainContent" style="display:none">
      <div class="summary">
        <div class="stat"><div class="val" id="statDevices">0</div><div class="lbl">Devices Scanned</div></div>
        <div class="stat"><div class="val" id="statHigh" style="color:#f85149">0</div><div class="lbl">HIGH Findings</div></div>
        <div class="stat"><div class="val" id="statAvg">0</div><div class="lbl">Avg Security Score</div></div>
        <div class="stat"><div class="val" id="statSecure" style="color:#3fb950">0</div><div class="lbl">Secure Devices</div></div>
      </div>
      <div class="cards" id="deviceCards"></div>
      <div class="charts">
        <div class="chart-box"><h2>Security Scores by Device</h2><canvas id="scoreChart"></canvas></div>
        <div class="chart-box"><h2>Findings Severity Breakdown</h2><canvas id="severityChart"></canvas></div>
      </div>
    </div>
  </div>
</div>

<!-- HISTORY PAGE -->
<div id="page-history" class="page">
  <div class="container">
    <div class="scan-bar">
      <h2 style="color:#e6edf3; font-size:1rem;">All Previous Scans</h2>
    </div>
    <div id="historyEmpty" class="empty">
      <h2>No scan history yet</h2>
      <p>Run your first scan to start building history</p>
    </div>
    <table class="history-table" id="historyTable" style="display:none">
      <thead>
        <tr>
          <th>#</th>
          <th>Timestamp</th>
          <th>Devices</th>
          <th>HIGH Findings</th>
          <th>Avg Score</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody id="historyBody"></tbody>
    </table>
  </div>
</div>

<script>
  let scoreChart    = null;
  let severityChart = null;
  let polling       = null;

  function showTab(name) {
    document.querySelectorAll(".tab").forEach((t,i) => {
      t.classList.toggle("active", ["live","history"][i] === name);
    });
    document.querySelectorAll(".page").forEach(p => p.classList.remove("active"));
    document.getElementById("page-" + name).classList.add("active");
    if (name === "history") loadHistory();
  }

  async function triggerScan() {
    const btn = document.getElementById("scanBtn");
    btn.disabled = true;
    document.getElementById("scanStatus").textContent = "Scanning devices...";
    await fetch("/api/scan", { method: "POST" });
    polling = setInterval(checkResults, 1500);
  }

  async function checkResults() {
    const res  = await fetch("/api/results");
    const data = await res.json();
    if (!data.running && data.results.length > 0) {
      clearInterval(polling);
      document.getElementById("scanBtn").disabled = false;
      document.getElementById("scanStatus").textContent = "Scan complete — saved to history";
      document.getElementById("lastScan").textContent   = "Last scan: " + data.last_scan;
      renderDashboard(data.results);
    }
  }

  function riskColor(risk) {
    return risk === "HIGH" ? "#f85149" : risk === "MEDIUM" ? "#e3b341" : "#3fb950";
  }

  function renderDashboard(results) {
    document.getElementById("emptyState").style.display  = "none";
    document.getElementById("mainContent").style.display = "block";

    const highCount   = results.reduce((a,r) => a + r.findings.filter(f=>f[0]==="HIGH").length, 0);
    const avgScore    = Math.round(results.reduce((a,r) => a + r.score, 0) / results.length);
    const secureCount = results.filter(r => r.risk_level === "LOW").length;

    document.getElementById("statDevices").textContent = results.length;
    document.getElementById("statHigh").textContent    = highCount;
    document.getElementById("statAvg").textContent     = avgScore;
    document.getElementById("statSecure").textContent  = secureCount;

    const cards = document.getElementById("deviceCards");
    cards.innerHTML = "";
    results.forEach(r => {
      const risk = r.risk_level || "HIGH";
      cards.innerHTML += `
        <div class="card ${risk}">
          <div class="card-header">
            <h3>${r.device_id}</h3>
            <span class="badge ${risk}">${risk}</span>
          </div>
          <div class="device-type">${r.device_type} &mdash; ${r.host}:${r.port}</div>
          <div class="score-row">
            <div class="score-num ${risk}">${r.score}</div>
            <div class="progress-bar">
              <div class="progress-fill ${risk}" style="width:${r.score}%"></div>
            </div>
          </div>
          <ul class="findings-list">
            ${r.findings.map(f=>`
              <li><span class="dot ${f[0]}"></span><span>${f[1]}</span></li>
            `).join("")}
          </ul>
        </div>`;
    });

    const labels = results.map(r => r.device_id);
    const scores = results.map(r => r.score);
    const colors = results.map(r => riskColor(r.risk_level));

    if (scoreChart) scoreChart.destroy();
    scoreChart = new Chart(document.getElementById("scoreChart"), {
      type: "bar",
      data: { labels, datasets: [{ label: "Score", data: scores, backgroundColor: colors, borderRadius: 6 }] },
      options: {
        scales: {
          y: { min:0, max:100, ticks:{color:"#8b949e"}, grid:{color:"#21262d"} },
          x: { ticks:{color:"#8b949e"}, grid:{color:"#21262d"} }
        },
        plugins: { legend: { display: false } }
      }
    });

    const sev = { HIGH:0, MED:0, LOW:0, INFO:0 };
    results.forEach(r => r.findings.forEach(f => { if(sev[f[0]]!==undefined) sev[f[0]]++; }));

    if (severityChart) severityChart.destroy();
    severityChart = new Chart(document.getElementById("severityChart"), {
      type: "doughnut",
      data: {
        labels: ["HIGH","MEDIUM","LOW","INFO"],
        datasets: [{ data:[sev.HIGH,sev.MED,sev.LOW,sev.INFO],
          backgroundColor:["#f85149","#e3b341","#3fb950","#58a6ff"], borderWidth:0 }]
      },
      options: { plugins: { legend: { labels: { color:"#c9d1d9" } } } }
    });
  }

  async function loadHistory() {
    const res  = await fetch("/api/history");
    const data = await res.json();

    if (data.length === 0) {
      document.getElementById("historyEmpty").style.display = "block";
      document.getElementById("historyTable").style.display = "none";
      return;
    }

    document.getElementById("historyEmpty").style.display = "none";
    document.getElementById("historyTable").style.display = "table";

    const body = document.getElementById("historyBody");
    body.innerHTML = "";
    data.forEach((entry, i) => {
      const scoreColor = entry.avg_score >= 80 ? "#3fb950" : entry.avg_score >= 50 ? "#e3b341" : "#f85149";
      body.innerHTML += `
        <tr>
          <td style="color:#8b949e">${data.length - i}</td>
          <td>${entry.timestamp}</td>
          <td>${entry.device_count}</td>
          <td style="color:#f85149">${entry.high_count}</td>
          <td style="color:${scoreColor}">${entry.avg_score}/100</td>
          <td style="display:flex; gap:8px;">
            <button class="secondary" onclick="viewScan(${data.length - 1 - i})">View</button>
            <a href="/api/report/${data.length - 1 - i}" download>
              <button class="secondary">⬇ Report</button>
            </a>
          </td>
        </tr>`;
    });
  }

  async function viewScan(index) {
    const res    = await fetch("/api/history/" + index);
    const entry  = await res.json();
    showTab("live");
    document.getElementById("lastScan").textContent = "Viewing: " + entry.timestamp;
    renderDashboard(entry.results);
  }
</script>
</body>
</html>
"""

if __name__ == "__main__":
    print("\n" + "="*55)
    print("  IoT Security Dashboard")
    print("  Open: http://127.0.0.1:5000")
    print("  Make sure network_manager.py is running first!")
    print("="*55 + "\n")
    app.run(debug=False, host="127.0.0.1", port=5000)
