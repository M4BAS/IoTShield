"""
Vulnerable Smart Bulb Simulator — Docker container
IP: 172.20.0.30  |  Ports: 80 (HTTP admin), 23 (Telnet), 9001 (IoT protocol)
Vulnerabilities:
  - Default credentials admin/admin
  - No TLS encryption
  - Device state readable without authentication
  - Outdated firmware v1.0.0
  - Telnet port open
"""
import socket, threading, json
from http.server import HTTPServer, BaseHTTPRequestHandler

DEVICE_ID = "bulb-docker-001"
MODEL     = "LumiSmart Colour Bulb A19"
FIRMWARE  = "v1.0.0"
CREDS     = {"admin": "admin", "root": "root", "user": "1234"}

state = {
    "power": "on",
    "brightness": 80,
    "colour": "#FFFFFF",
    "colour_temp": 4000,
    "encryption": "None",
    "secure": False
}

BULB_HTML = """<!DOCTYPE html>
<html><head><title>LumiSmart Bulb — Admin</title>
<style>
body{font-family:Arial,sans-serif;background:#0d1117;color:#c9d1d9;margin:0;}
.header{background:#161b22;padding:20px 30px;border-bottom:2px solid #30363d;display:flex;align-items:center;gap:15px;}
.header h1{margin:0;color:#f0c040;font-size:1.4rem;}
.container{padding:30px;max-width:800px;}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:20px;margin-bottom:16px;}
.card h3{margin:0 0 15px;color:#f0c040;font-size:1rem;}
.row{display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid #21262d;font-size:.88rem;}
.row:last-child{border:none;} .lbl{color:#8b949e;} .val{color:#3fb950;}
.badge{padding:2px 8px;border-radius:12px;font-size:.72rem;font-weight:600;}
.badge.danger{background:rgba(248,81,73,.15);color:#f85149;border:1px solid rgba(248,81,73,.4);}
.alert{background:rgba(248,81,73,.1);border:1px solid rgba(248,81,73,.4);border-radius:6px;padding:12px 16px;margin-bottom:16px;font-size:.85rem;color:#f85149;}
.bulb{font-size:4rem;text-align:center;padding:20px;}
</style></head>
<body>
<div class="header">
  <span style="font-size:1.8rem;">💡</span>
  <div><h1>LumiSmart Colour Bulb A19</h1>
  <p style="margin:0;color:#8b949e;font-size:.8rem;">Firmware v1.0.0 &nbsp;|&nbsp; Admin Panel &nbsp;|&nbsp;
  <span style="color:#f85149;">⚠ No Encryption</span></p></div>
</div>
<div class="container">
  <div class="alert">⚠ Default credentials active (admin/admin). No TLS. Device state exposed without login. Telnet open on port 23.</div>
  <div class="bulb">💡</div>
  <div class="card">
    <h3>Device Status</h3>
    <div class="row"><span class="lbl">Model</span><span class="val">LumiSmart Colour Bulb A19</span></div>
    <div class="row"><span class="lbl">Firmware</span><span class="val">v1.0.0 <span class="badge danger">Outdated</span></span></div>
    <div class="row"><span class="lbl">Power</span><span class="val">ON</span></div>
    <div class="row"><span class="lbl">Brightness</span><span class="val">80%</span></div>
    <div class="row"><span class="lbl">Colour Temp</span><span class="val">4000K (Warm White)</span></div>
  </div>
  <div class="card">
    <h3>Security Status</h3>
    <div class="row"><span class="lbl">Admin Password</span><span class="val">admin <span class="badge danger">Default</span></span></div>
    <div class="row"><span class="lbl">Encryption</span><span class="val"><span class="badge danger">None</span></span></div>
    <div class="row"><span class="lbl">Telnet</span><span class="val"><span class="badge danger">Open (port 23)</span></span></div>
    <div class="row"><span class="lbl">Auth on Status</span><span class="val"><span class="badge danger">Not Required</span></span></div>
    <div class="row"><span class="lbl">Firmware Updates</span><span class="val"><span class="badge danger">Manual Only</span></span></div>
  </div>
</div></body></html>"""

class BulbHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args): pass
    def do_GET(self):
        if self.path in ["/", "/status"]:
            body = BULB_HTML.encode()
            ct   = "text/html"
        elif self.path == "/api/info":
            body = json.dumps({
                "device_id": DEVICE_ID, "model": MODEL,
                "firmware": FIRMWARE, "encryption": "None",
                "open_ports": [23, 80, 9001],
                "auth_required": False
            }).encode()
            ct = "application/json"
        elif self.path == "/api/state":
            # State exposed with NO authentication
            body = json.dumps({"state": state, "auth_required": False}).encode()
            ct   = "application/json"
        else:
            self.send_response(301)
            self.send_header("Location", "/"); self.end_headers(); return
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Server", "LumiSmart-HTTPD/1.0")
        self.end_headers()
        self.wfile.write(body)


def telnet_server():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 23)); s.listen(5)
    print("[BULB] Telnet listening on port 23 (INSECURE)", flush=True)
    while True:
        try:
            conn, addr = s.accept()
            conn.sendall(b"\r\nLumiSmart Bulb A19\r\nLogin: ")
            conn.recv(1024)
            conn.sendall(b"Password: ")
            conn.recv(1024)
            conn.sendall(b"\r\nWelcome to LumiSmart Shell\r\n# ")
            conn.close()
        except: pass


def iot_protocol():
    """IoT Shield scanner protocol on port 9001"""
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 9001)); s.listen(5)
    print("[BULB] IoT protocol on port 9001", flush=True)
    while True:
        try:
            conn, addr = s.accept()
            raw  = b""
            while b"\n" not in raw:
                chunk = conn.recv(4096)
                if not chunk: break
                raw += chunk
            data   = json.loads(raw.decode(errors="ignore").strip())
            action = data.get("action", "")
            if action == "info":
                conn.sendall((json.dumps({
                    "device_id": DEVICE_ID, "device_type": "SmartBulb",
                    "model": MODEL, "firmware": FIRMWARE,
                    "encryption": "None", "open_ports": [23, 80, 9001],
                    "auth_required": False
                }) + "\n").encode())
            elif action == "auth":
                u, p = data.get("username", ""), data.get("password", "")
                if CREDS.get(u) == p:
                    conn.sendall((json.dumps({"status": "ok", "token": "bulb_tok_123"}) + "\n").encode())
                    print(f"[BULB] ⚠ Default creds accepted: {u}/{p}", flush=True)
                else:
                    conn.sendall((json.dumps({"status": "fail"}) + "\n").encode())
            elif action == "status":
                # No auth required — vulnerability
                conn.sendall((json.dumps({"state": state, "auth_required": False}) + "\n").encode())
            elif action == "command":
                cmd = data.get("cmd", "")
                if cmd.startswith("set_brightness:"):
                    state["brightness"] = int(cmd.split(":")[1])
                conn.sendall((json.dumps({"result": "ok"}) + "\n").encode())
            else:
                conn.sendall((json.dumps({"error": "unknown action"}) + "\n").encode())
            conn.close()
        except: pass


if __name__ == "__main__":
    print(f"[BULB] Starting {MODEL} ({DEVICE_ID}) — Firmware {FIRMWARE}", flush=True)
    print("[BULB] WARNING: Running in VULNERABLE mode", flush=True)
    for fn in [telnet_server, iot_protocol]:
        threading.Thread(target=fn, daemon=True).start()
    print("[BULB] HTTP admin panel on port 80", flush=True)
    HTTPServer(("0.0.0.0", 80), BulbHandler).serve_forever()
