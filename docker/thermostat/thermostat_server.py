"""
Vulnerable Smart Thermostat Simulator — Docker container
IP: 172.20.0.40  |  Ports: 80 (HTTP admin), 23 (Telnet), 8080 (alt), 9002 (IoT protocol)
Vulnerabilities:
  - Default credentials admin/admin
  - No TLS encryption
  - Temperature schedule readable without authentication (reveals occupancy)
  - Telnet port open
  - Outdated firmware v1.0.0
"""
import socket, threading, json
from http.server import HTTPServer, BaseHTTPRequestHandler

DEVICE_ID = "therm-docker-001"
MODEL     = "NestMate Pro Thermostat T3"
FIRMWARE  = "v1.0.0"
CREDS     = {"admin": "admin", "root": "root", "user": "1234"}

state = {
    "current_temp": 22.5,
    "target_temp":  21.0,
    "mode":         "heating",
    "humidity":     55,
    "encryption":   "None",
    "secure":       False
}

SCHEDULE = {
    "monday":    [{"time": "06:30", "temp": 21}, {"time": "08:00", "temp": 18}, {"time": "17:30", "temp": 22}],
    "tuesday":   [{"time": "06:30", "temp": 21}, {"time": "08:00", "temp": 18}, {"time": "18:00", "temp": 22}],
    "wednesday": [{"time": "07:00", "temp": 21}, {"time": "09:00", "temp": 18}, {"time": "17:00", "temp": 22}],
    "saturday":  [{"time": "08:30", "temp": 22}, {"time": "23:00", "temp": 18}],
    "sunday":    [{"time": "09:00", "temp": 22}, {"time": "22:00", "temp": 18}],
}

THERM_HTML = """<!DOCTYPE html>
<html><head><title>NestMate Pro — Admin</title>
<style>
body{font-family:Arial,sans-serif;background:#0d1117;color:#c9d1d9;margin:0;}
.header{background:#161b22;padding:20px 30px;border-bottom:2px solid #30363d;display:flex;align-items:center;gap:15px;}
.header h1{margin:0;color:#f07840;font-size:1.4rem;}
.container{padding:30px;max-width:800px;}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:20px;margin-bottom:16px;}
.card h3{margin:0 0 15px;color:#f07840;font-size:1rem;}
.row{display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid #21262d;font-size:.88rem;}
.row:last-child{border:none;} .lbl{color:#8b949e;} .val{color:#3fb950;}
.badge{padding:2px 8px;border-radius:12px;font-size:.72rem;font-weight:600;}
.badge.danger{background:rgba(248,81,73,.15);color:#f85149;border:1px solid rgba(248,81,73,.4);}
.alert{background:rgba(248,81,73,.1);border:1px solid rgba(248,81,73,.4);border-radius:6px;padding:12px 16px;margin-bottom:16px;font-size:.85rem;color:#f85149;}
.temp-display{text-align:center;padding:20px;font-size:3.5rem;font-weight:700;color:#f07840;}
.temp-display span{font-size:1rem;color:#8b949e;display:block;margin-top:4px;}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px;}
</style></head>
<body>
<div class="header">
  <span style="font-size:1.8rem;">🌡️</span>
  <div><h1>NestMate Pro Thermostat T3</h1>
  <p style="margin:0;color:#8b949e;font-size:.8rem;">Firmware v1.0.0 &nbsp;|&nbsp; Admin Panel &nbsp;|&nbsp;
  <span style="color:#f85149;">⚠ Schedule Exposed Without Login</span></p></div>
</div>
<div class="container">
  <div class="alert">⚠ Default credentials (admin/admin). Schedule reveals occupancy patterns. No TLS. Telnet on port 23.</div>
  <div class="temp-display">22.5°C <span>Target: 21.0°C | Mode: Heating</span></div>
  <div class="grid">
    <div class="card">
      <h3>Device Status</h3>
      <div class="row"><span class="lbl">Model</span><span class="val">NestMate Pro T3</span></div>
      <div class="row"><span class="lbl">Firmware</span><span class="val">v1.0.0 <span class="badge danger">Outdated</span></span></div>
      <div class="row"><span class="lbl">Current Temp</span><span class="val">22.5°C</span></div>
      <div class="row"><span class="lbl">Humidity</span><span class="val">55%</span></div>
      <div class="row"><span class="lbl">Mode</span><span class="val">Heating</span></div>
    </div>
    <div class="card">
      <h3>Security Status</h3>
      <div class="row"><span class="lbl">Admin Password</span><span class="val">admin <span class="badge danger">Default</span></span></div>
      <div class="row"><span class="lbl">Encryption</span><span class="val"><span class="badge danger">None — Plaintext</span></span></div>
      <div class="row"><span class="lbl">Telnet</span><span class="val"><span class="badge danger">Open (port 23)</span></span></div>
      <div class="row"><span class="lbl">Schedule Auth</span><span class="val"><span class="badge danger">Not Required</span></span></div>
    </div>
  </div>
  <div class="card">
    <h3>⚠ Occupancy Schedule — Exposed Without Authentication</h3>
    <div class="row"><span class="lbl">Mon–Fri Leave</span><span class="val">~08:00 (temp drops to 18°C)</span></div>
    <div class="row"><span class="lbl">Mon–Fri Return</span><span class="val">~17:30 (temp rises to 22°C)</span></div>
    <div class="row"><span class="lbl">Weekend Wake</span><span class="val">~08:30–09:00</span></div>
    <div class="row"><span class="lbl">Risk</span><span class="val"><span class="badge danger">Reveals when house is empty — burglary risk</span></span></div>
  </div>
</div></body></html>"""

class ThermostatHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args): pass
    def do_GET(self):
        if self.path in ["/", "/status"]:
            body = THERM_HTML.encode(); ct = "text/html"
        elif self.path == "/api/info":
            body = json.dumps({
                "device_id": DEVICE_ID, "model": MODEL,
                "firmware": FIRMWARE, "encryption": "None",
                "open_ports": [23, 80, 8080, 9002], "auth_required": False
            }).encode(); ct = "application/json"
        elif self.path == "/api/state":
            body = json.dumps({"state": state, "auth_required": False}).encode()
            ct = "application/json"
        elif self.path == "/api/schedule":
            # Schedule exposed with NO authentication — reveals occupancy
            body = json.dumps({"schedule": SCHEDULE, "auth_required": False}).encode()
            ct = "application/json"
        else:
            self.send_response(301)
            self.send_header("Location", "/"); self.end_headers(); return
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Server", "NestMate-HTTPD/1.0")
        self.end_headers()
        self.wfile.write(body)


def telnet_server():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 23)); s.listen(5)
    print("[THERM] Telnet listening on port 23 (INSECURE)", flush=True)
    while True:
        try:
            conn, addr = s.accept()
            conn.sendall(b"\r\nNestMate Pro Thermostat\r\nLogin: ")
            conn.recv(1024)
            conn.sendall(b"Password: ")
            conn.recv(1024)
            conn.sendall(b"\r\nWelcome to NestMate Shell\r\n# ")
            conn.close()
        except: pass


def iot_protocol():
    """IoT Shield scanner protocol on port 9002"""
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 9002)); s.listen(5)
    print("[THERM] IoT protocol on port 9002", flush=True)
    while True:
        try:
            conn, addr = s.accept()
            raw = b""
            while b"\n" not in raw:
                chunk = conn.recv(4096)
                if not chunk: break
                raw += chunk
            data   = json.loads(raw.decode(errors="ignore").strip())
            action = data.get("action", "")
            if action == "info":
                conn.sendall((json.dumps({
                    "device_id": DEVICE_ID, "device_type": "SmartThermostat",
                    "model": MODEL, "firmware": FIRMWARE,
                    "encryption": "None", "open_ports": [23, 80, 8080, 9002],
                    "auth_required": False
                }) + "\n").encode())
            elif action == "auth":
                u, p = data.get("username", ""), data.get("password", "")
                if CREDS.get(u) == p:
                    conn.sendall((json.dumps({"status": "ok", "token": "therm_tok_456"}) + "\n").encode())
                    print(f"[THERM] ⚠ Default creds accepted: {u}/{p}", flush=True)
                else:
                    conn.sendall((json.dumps({"status": "fail"}) + "\n").encode())
            elif action == "status":
                conn.sendall((json.dumps({"state": state, "auth_required": False}) + "\n").encode())
            elif action == "command":
                cmd = data.get("cmd", "")
                if cmd.startswith("set_temp:"):
                    state["target_temp"] = float(cmd.split(":")[1])
                conn.sendall((json.dumps({"result": "ok"}) + "\n").encode())
            else:
                conn.sendall((json.dumps({"error": "unknown action"}) + "\n").encode())
            conn.close()
        except: pass


if __name__ == "__main__":
    print(f"[THERM] Starting {MODEL} ({DEVICE_ID}) — Firmware {FIRMWARE}", flush=True)
    print("[THERM] WARNING: Running in VULNERABLE mode", flush=True)
    for fn in [telnet_server, iot_protocol]:
        threading.Thread(target=fn, daemon=True).start()
    # Alt HTTP on 8080
    threading.Thread(
        target=lambda: HTTPServer(("0.0.0.0", 8080), ThermostatHandler).serve_forever(),
        daemon=True
    ).start()
    print("[THERM] HTTP admin panel on ports 80 and 8080", flush=True)
    HTTPServer(("0.0.0.0", 80), ThermostatHandler).serve_forever()
