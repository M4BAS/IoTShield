"""Vulnerable HTTP admin panel for IP camera - port 80 and 8080"""
from http.server import HTTPServer, BaseHTTPRequestHandler
import threading, base64, json

CREDENTIALS = {"admin": "admin", "root": "", "guest": "guest"}
MODEL       = "SecureEye Pro 4K"
FIRMWARE    = "v1.0.0"

HTML = """<!DOCTYPE html>
<html>
<head><title>SecureEye Pro 4K - Admin Panel</title>
<style>
body{font-family:Arial,sans-serif;background:#1a1a2e;color:#eee;margin:0;}
.header{background:#16213e;padding:20px 30px;border-bottom:2px solid #0f3460;}
.header h1{margin:0;color:#e94560;font-size:1.4rem;}
.header p{margin:4px 0 0;color:#888;font-size:.85rem;}
.nav{background:#0f3460;padding:10px 30px;display:flex;gap:20px;}
.nav a{color:#eee;text-decoration:none;font-size:.9rem;padding:5px 12px;border-radius:4px;}
.nav a:hover{background:#e94560;}
.container{padding:30px;}
.card{background:#16213e;border:1px solid #0f3460;border-radius:8px;padding:20px;margin-bottom:20px;}
.card h3{margin:0 0 15px;color:#e94560;}
.info-row{display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid #0f3460;font-size:.9rem;}
.info-row:last-child{border:none;}
.label{color:#888;}
.value{color:#4ecca3;}
.badge{background:#e94560;color:#fff;padding:2px 8px;border-radius:4px;font-size:.75rem;}
.badge.ok{background:#4ecca3;color:#000;}
.stream-box{background:#000;border:1px solid #0f3460;border-radius:6px;padding:40px;text-align:center;color:#4ecca3;}
.btn{background:#e94560;color:#fff;border:none;padding:8px 18px;border-radius:4px;cursor:pointer;font-size:.85rem;}
.alert{background:rgba(233,69,96,.15);border:1px solid #e94560;border-radius:6px;padding:12px;margin-bottom:15px;font-size:.85rem;color:#e94560;}
</style></head>
<body>
<div class="header">
  <h1>SecureEye Pro 4K</h1>
  <p>IP Camera Administration Panel &nbsp;|&nbsp; Firmware: v1.0.0 &nbsp;|&nbsp; <span style="color:#e94560"> Default credentials active</span></p>
</div>
<div class="nav">
  <a href="/">Dashboard</a>
  <a href="/stream">Live Stream</a>
  <a href="/settings">Settings</a>
  <a href="/logs">Motion Logs</a>
</div>
<div class="container">
  <div class="alert"> Security Warning: Default credentials are active. Change your password immediately.</div>
  <div class="card">
    <h3>Device Information</h3>
    <div class="info-row"><span class="label">Model</span><span class="value">SecureEye Pro 4K</span></div>
    <div class="info-row"><span class="label">Firmware</span><span class="value">v1.0.0 <span class="badge">Outdated</span></span></div>
    <div class="info-row"><span class="label">Encryption</span><span class="value">None <span class="badge">INSECURE</span></span></div>
    <div class="info-row"><span class="label">RTSP Stream</span><span class="value">rtsp:<span>Active</span></span></div>
    <div class="info-row"><span class="label">Authentication</span><span class="value">admin / admin <span class="badge">Default</span></span></div>
    <div class="info-row"><span class="label">Recording</span><span class="value"><span class="badge ok">Active</span></span></div>
    <div class="info-row"><span class="label">Telnet</span><span class="value">Port 23 <span class="badge">Open</span></span></div>
  </div>
  <div class="card">
    <h3>Live Stream</h3>
    <div class="stream-box">
       RTSP Stream Active<br/><br/>
      <code style="font-size:.9rem;">rtsp://[camera-ip]:554/live</code><br/><br/>
      <span style="color:#888;font-size:.8rem;">No authentication required — stream is publicly accessible</span>
    </div>
  </div>
</div>
</body></html>"""

LOGS_HTML = """<!DOCTYPE html>
<html><head><title>Motion Logs</title>
<style>body{font-family:Arial;background:#1a1a2e;color:#eee;padding:30px;}
table{width:100%;border-collapse:collapse;}
th,td{padding:10px;border:1px solid #0f3460;text-align:left;}
th{background:#0f3460;}tr:hover{background:#16213e;}</style></head>
<body><h2 style="color:#e94560">Motion Event Log</h2>
<p style="color:#e94560;font-size:.85rem">⚠ Accessible without authentication</p>
<table><tr><th>Time</th><th>Event</th><th>Zone</th><th>Snapshot</th></tr>
<tr><td>2026-03-10 08:12:33</td><td>Motion Detected</td><td>Zone A - Front Door</td><td>snap_001.jpg</td></tr>
<tr><td>2026-03-10 09:45:17</td><td>Motion Detected</td><td>Zone B - Parking</td><td>snap_002.jpg</td></tr>
<tr><td>2026-03-10 11:02:44</td><td>Motion Detected</td><td>Zone A - Front Door</td><td>snap_003.jpg</td></tr>
<tr><td>2026-03-10 13:30:09</td><td>Person Detected</td><td>Zone C - Server Room</td><td>snap_004.jpg</td></tr>
</table></body></html>"""

class CameraHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args): pass
    def do_GET(self):
        if self.path in ["/", "/dashboard"]:
            self.send_response(200)
            self.send_header("Content-Type","text/html")
            self.send_header("Server","SecureEye-HTTPD/1.0")
            self.end_headers()
            self.wfile.write(HTML.encode())
        elif self.path == "/logs":
            self.send_response(200)
            self.send_header("Content-Type","text/html")
            self.end_headers()
            self.wfile.write(LOGS_HTML.encode())
        elif self.path == "/api/info":
            self.send_response(200)
            self.send_header("Content-Type","application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "model":MODEL,"firmware":FIRMWARE,
                "credentials":"admin/admin","encryption":"none",
                "rtsp":"rtsp://[ip]:554/live","auth_required":False
            }).encode())
        else:
            self.send_response(301)
            self.send_header("Location","/")
            self.end_headers()

def start(port):
    HTTPServer(("0.0.0.0", port), CameraHandler).serve_forever()

if __name__ == "__main__":
    print(f"[ADMIN] HTTP admin panel on ports 80 and 8080", flush=True)
    threading.Thread(target=start, args=(8080,), daemon=True).start()
    start(80)
