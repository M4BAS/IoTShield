"""
Vulnerable Smart Router Simulator
- HTTP admin panel on port 80 (default creds admin/admin)
- DNS rebinding vulnerability on port 53
- No CSRF protection
- WPS enabled
- Remote management on
- Firmware v1.2.0
"""
import socket, threading, json
from http.server import HTTPServer, BaseHTTPRequestHandler

MODEL    = "HomeConnect Pro Router"
FIRMWARE = "v1.2.0"
CREDS    = {"admin":"admin","root":"root","admin":"password"}

ROUTER_HTML = """<!DOCTYPE html>
<html><head><title>HomeConnect Pro - Admin</title>
<style>
body{font-family:Arial,sans-serif;background:#0d1117;color:#c9d1d9;margin:0;}
.header{background:#161b22;padding:20px 30px;border-bottom:2px solid #30363d;display:flex;align-items:center;gap:15px;}
.header h1{margin:0;color:#58a6ff;font-size:1.4rem;}
.nav{background:#161b22;padding:0 30px;display:flex;gap:5px;border-bottom:1px solid #30363d;}
.nav a{color:#8b949e;text-decoration:none;padding:12px 16px;display:block;font-size:.9rem;}
.nav a:hover,.nav a.active{color:#58a6ff;border-bottom:2px solid #58a6ff;}
.container{padding:30px;max-width:900px;}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:20px;margin-bottom:16px;}
.card h3{margin:0 0 15px;color:#58a6ff;font-size:1rem;}
.row{display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid #21262d;font-size:.88rem;}
.row:last-child{border:none;} .lbl{color:#8b949e;} .val{color:#3fb950;}
.badge{padding:2px 8px;border-radius:12px;font-size:.72rem;font-weight:600;}
.badge.danger{background:rgba(248,81,73,.15);color:#f85149;border:1px solid rgba(248,81,73,.4);}
.badge.ok{background:rgba(63,185,80,.15);color:#3fb950;border:1px solid rgba(63,185,80,.4);}
.alert{background:rgba(248,81,73,.1);border:1px solid rgba(248,81,73,.4);border-radius:6px;padding:12px 16px;margin-bottom:16px;font-size:.85rem;color:#f85149;}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px;}
</style></head>
<body>
<div class="header">
  <span style="font-size:1.8rem;">📡</span>
  <div><h1>HomeConnect Pro Router</h1>
  <p style="margin:0;color:#8b949e;font-size:.8rem;">Firmware v1.2.0 &nbsp;|&nbsp; Admin Panel &nbsp;|&nbsp; <span style="color:#f85149">⚠ Remote Management: ON</span></p></div>
</div>
<div class="nav">
  <a href="/" class="active">Status</a>
  <a href="/wireless">Wireless</a>
  <a href="/security">Security</a>
  <a href="/dns">DNS Settings</a>
  <a href="/logs">Logs</a>
</div>
<div class="container">
  <div class="alert">⚠ Critical: Default credentials active (admin/admin). Remote management enabled. WPS enabled. No CSRF protection.</div>
  <div class="grid">
    <div class="card">
      <h3>Device Status</h3>
      <div class="row"><span class="lbl">Model</span><span class="val">HomeConnect Pro</span></div>
      <div class="row"><span class="lbl">Firmware</span><span class="val">v1.2.0 <span class="badge danger">Outdated</span></span></div>
      <div class="row"><span class="lbl">Uptime</span><span class="val">14 days, 6 hours</span></div>
      <div class="row"><span class="lbl">WAN IP</span><span class="val">203.0.113.45</span></div>
      <div class="row"><span class="lbl">LAN IP</span><span class="val">192.168.1.1</span></div>
    </div>
    <div class="card">
      <h3>Security Status</h3>
      <div class="row"><span class="lbl">Admin Password</span><span class="val">admin <span class="badge danger">Default</span></span></div>
      <div class="row"><span class="lbl">Remote Mgmt</span><span class="val"><span class="badge danger">Enabled</span></span></div>
      <div class="row"><span class="lbl">WPS</span><span class="val"><span class="badge danger">Enabled</span></span></div>
      <div class="row"><span class="lbl">CSRF Protection</span><span class="val"><span class="badge danger">Disabled</span></span></div>
      <div class="row"><span class="lbl">DNS Rebinding</span><span class="val"><span class="badge danger">Unprotected</span></span></div>
    </div>
  </div>
  <div class="card">
    <h3>DNS Rebinding Vulnerability</h3>
    <div class="row"><span class="lbl">DNS Rebinding Protection</span><span class="val"><span class="badge danger">DISABLED</span></span></div>
    <div class="row"><span class="lbl">Private IP Filtering</span><span class="val"><span class="badge danger">DISABLED</span></span></div>
    <div class="row"><span class="lbl">Attack Surface</span><span class="val">Admin panel accessible via DNS rebinding from any website</span></div>
    <div class="row"><span class="lbl">Risk</span><span class="val"><span class="badge danger">CRITICAL — Router takeover possible</span></span></div>
  </div>
</div>
</body></html>"""

DNS_HTML = """<!DOCTYPE html>
<html><head><title>DNS Settings</title>
<style>body{font-family:Arial;background:#0d1117;color:#c9d1d9;padding:30px;}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:20px;margin-bottom:16px;}
h3{color:#58a6ff;} .row{display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid #21262d;font-size:.88rem;}
.lbl{color:#8b949e;} .val{color:#3fb950;}
.badge{padding:2px 8px;border-radius:12px;font-size:.72rem;background:rgba(248,81,73,.15);color:#f85149;border:1px solid rgba(248,81,73,.4);}
.alert{background:rgba(248,81,73,.1);border:1px solid rgba(248,81,73,.4);border-radius:6px;padding:12px;margin-bottom:16px;font-size:.85rem;color:#f85149;}
</style></head>
<body>
<h2 style="color:#58a6ff">DNS Configuration</h2>
<div class="alert">⚠ DNS Rebinding Protection is DISABLED. Attackers can control this router via malicious websites.</div>
<div class="card">
  <h3>DNS Settings</h3>
  <div class="row"><span class="lbl">Primary DNS</span><span class="val">8.8.8.8</span></div>
  <div class="row"><span class="lbl">Secondary DNS</span><span class="val">8.8.4.4</span></div>
  <div class="row"><span class="lbl">DNS Rebinding Protection</span><span class="val"><span class="badge">DISABLED</span></span></div>
  <div class="row"><span class="lbl">Local Domain Filter</span><span class="val"><span class="badge">DISABLED</span></span></div>
  <div class="row"><span class="lbl">DNSSEC</span><span class="val"><span class="badge">DISABLED</span></span></div>
</div>
<div class="card">
  <h3>How DNS Rebinding Works Against This Router</h3>
  <p style="font-size:.85rem;color:#8b949e;line-height:1.7;">
    1. Victim visits attacker's website (evil.com)<br/>
    2. evil.com's DNS initially resolves to attacker's server<br/>
    3. After browser caches TTL expires, DNS rebinds to 192.168.1.1 (this router)<br/>
    4. Browser's same-origin policy is bypassed — attacker's JS now talks to the router<br/>
    5. Admin panel accessible — attacker changes DNS, opens ports, extracts credentials<br/>
    6. Router fully compromised without ever knowing the admin password
  </p>
</div>
</body></html>"""

class RouterHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args): pass
    def do_GET(self):
        if self.path in ["/","/?","/status"]:
            body = ROUTER_HTML.encode()
        elif self.path == "/dns":
            body = DNS_HTML.encode()
        elif self.path == "/api/info":
            body = json.dumps({
                "model":MODEL,"firmware":FIRMWARE,
                "credentials":"admin/admin","wps":"enabled",
                "remote_management":"enabled","csrf_protection":"disabled",
                "dns_rebinding_protection":"disabled","encryption":"none"
            }).encode()
        elif self.path == "/api/status":
            body = json.dumps({
                "state":{"wan":"connected","wps":"enabled","remote_mgmt":"enabled"},
                "auth_required":False
            }).encode()
        else:
            self.send_response(301)
            self.send_header("Location","/")
            self.end_headers(); return
        self.send_response(200)
        self.send_header("Content-Type","text/html" if b"<html" in body else "application/json")
        self.send_header("Server","HomeConnect-HTTPD/1.2")
        self.send_header("X-Frame-Options","")  # No clickjacking protection
        self.end_headers()
        self.wfile.write(body)

def iot_protocol():
    """Respond to IoT Shield scanner on port 9001"""
    import json
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    s.bind(("0.0.0.0",9001)); s.listen(5)
    print("[ROUTER] IoT protocol on port 9001", flush=True)
    while True:
        try:
            conn,addr = s.accept()
            data = json.loads(conn.recv(4096).decode(errors="ignore").strip())
            action = data.get("action","")
            if action == "info":
                conn.sendall(json.dumps({
                    "device_id":"router-001","model":MODEL,
                    "firmware":FIRMWARE,"encryption":"None",
                    "ports_open":[23,80,443,8080,53],"auth_required":False,
                    "wps":"enabled","remote_management":"enabled"
                }).encode())
            elif action == "auth":
                u,p = data.get("username",""),data.get("password","")
                ok = (u=="admin" and p in ["admin","password"]) or (u=="root" and p=="root")
                if ok:
                    conn.sendall(json.dumps({"status":"ok","token":"router_abc"}).encode())
                    print(f"[ROUTER] ⚠ Default creds accepted: {u}/{p}", flush=True)
                else:
                    conn.sendall(json.dumps({"status":"error"}).encode())
            elif action == "status":
                conn.sendall(json.dumps({
                    "state":{"wps":"enabled","remote_mgmt":"enabled","dns_rebinding_protection":"disabled"},
                    "auth_required":False
                }).encode())
            else:
                conn.sendall(json.dumps({"error":"unknown"}).encode())
            conn.close()
        except: pass

if __name__=="__main__":
    print(f"[ROUTER] Starting {MODEL} - Firmware {FIRMWARE}", flush=True)
    print("[ROUTER] WARNING: Vulnerable mode - DNS rebinding unprotected", flush=True)
    threading.Thread(target=iot_protocol, daemon=True).start()
    print("[ROUTER] HTTP admin panel on ports 80 and 8080", flush=True)
    threading.Thread(target=lambda: HTTPServer(("0.0.0.0",8080),RouterHandler).serve_forever(), daemon=True).start()
    HTTPServer(("0.0.0.0",80), RouterHandler).serve_forever()
