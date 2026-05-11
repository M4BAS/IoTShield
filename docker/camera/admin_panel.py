from http.server import HTTPServer, BaseHTTPRequestHandler
import threading, json
 
HTML="""<!DOCTYPE html><html><head><title>SecureEye Pro 4K - Admin</title>
<style>body{font-family:Arial;background:#1a1a2e;color:#eee;margin:0}
.hdr{background:#16213e;padding:20px 30px;border-bottom:2px solid #0f3460}
.hdr h1{margin:0;color:#e94560;font-size:1.4rem}
.hdr p{margin:4px 0 0;color:#888;font-size:.85rem}
.nav{background:#0f3460;padding:10px 30px;display:flex;gap:20px}
.nav a{color:#eee;text-decoration:none;font-size:.9rem;padding:5px 12px;border-radius:4px}
.nav a:hover{background:#e94560}
.c{padding:30px}.card{background:#16213e;border:1px solid #0f3460;border-radius:8px;padding:20px;margin-bottom:20px}
.card h3{margin:0 0 15px;color:#e94560}
.row{display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid #0f3460;font-size:.9rem}
.row:last-child{border:none}.lbl{color:#888}.val{color:#4ecca3}
.b{background:#e94560;color:#fff;padding:2px 8px;border-radius:4px;font-size:.75rem}
.ok{background:#4ecca3;color:#000}
.alert{background:rgba(233,69,96,.15);border:1px solid #e94560;border-radius:6px;padding:12px;margin-bottom:15px;font-size:.85rem;color:#e94560}
.stream{background:#000;border:1px solid #0f3460;border-radius:6px;padding:40px;text-align:center;color:#4ecca3}
</style></head><body>
<div class="hdr"><h1>📷 SecureEye Pro 4K</h1>
<p>IP Camera Administration &nbsp;|&nbsp; Firmware: v1.0.0 &nbsp;|&nbsp; <span style="color:#e94560">⚠ Default credentials active</span></p></div>
<div class="nav"><a href="/">Dashboard</a><a href="/stream">Live Stream</a><a href="/logs">Motion Logs</a></div>
<div class="c">
<div class="alert">⚠ Security Warning: Default credentials active (admin/admin). No encryption. Telnet enabled.</div>
<div class="card"><h3>Device Information</h3>
<div class="row"><span class="lbl">Model</span><span class="val">SecureEye Pro 4K</span></div>
<div class="row"><span class="lbl">Firmware</span><span class="val">v1.0.0 <span class="b">Outdated</span></span></div>
<div class="row"><span class="lbl">Encryption</span><span class="val">None <span class="b">INSECURE</span></span></div>
<div class="row"><span class="lbl">RTSP Stream</span><span class="val">rtsp://[ip]:554/live <span class="b ok">Active</span></span></div>
<div class="row"><span class="lbl">Credentials</span><span class="val">admin / admin <span class="b">Default</span></span></div>
<div class="row"><span class="lbl">Telnet Port 23</span><span class="val"><span class="b">Open</span></span></div>
</div>
<div class="card"><h3>Live Stream</h3>
<div class="stream">🎥 RTSP Stream Active<br/><br/>
<code>rtsp://[camera-ip]:554/live</code><br/><br/>
<span style="color:#888;font-size:.8rem">No authentication required</span></div></div>
</div></body></html>"""
 
LOGS="""<!DOCTYPE html><html><head><title>Motion Logs</title>
<style>body{font-family:Arial;background:#1a1a2e;color:#eee;padding:30px}
table{width:100%;border-collapse:collapse}th,td{padding:10px;border:1px solid #0f3460;text-align:left}
th{background:#0f3460}tr:hover{background:#16213e}</style></head>
<body><h2 style="color:#e94560">Motion Event Log</h2>
<p style="color:#e94560;font-size:.85rem">⚠ Accessible without authentication</p>
<table><tr><th>Time</th><th>Event</th><th>Zone</th></tr>
<tr><td>2026-03-10 08:12:33</td><td>Motion Detected</td><td>Zone A - Front Door</td></tr>
<tr><td>2026-03-10 09:45:17</td><td>Motion Detected</td><td>Zone B - Parking</td></tr>
<tr><td>2026-03-10 11:02:44</td><td>Motion Detected</td><td>Zone A - Front Door</td></tr>
<tr><td>2026-03-10 13:30:09</td><td>Person Detected</td><td>Zone C - Server Room</td></tr>
</table></body></html>"""
 
class H(BaseHTTPRequestHandler):
    def log_message(self,f,*a): pass
    def do_GET(self):
        if self.path=="/logs":
            body=LOGS.encode()
        elif self.path=="/api/info":
            body=json.dumps({"model":"SecureEye Pro 4K","firmware":"v1.0.0","credentials":"admin/admin","encryption":"none","auth_required":False}).encode()
        else:
            body=HTML.encode()
        self.send_response(200)
        self.send_header("Content-Type","text/html" if b"<html" in body else "application/json")
        self.send_header("Server","SecureEye-HTTPD/1.0")
        self.end_headers(); self.wfile.write(body)
 
def start(p): HTTPServer(("0.0.0.0",p),H).serve_forever()
if __name__=="__main__":
    print("[ADMIN] HTTP panel on ports 80 and 8080",flush=True)
    threading.Thread(target=start,args=(8080,),daemon=True).start()
    start(80)
