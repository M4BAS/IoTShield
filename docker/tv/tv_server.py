"""
Vulnerable Smart TV — Docker 172.20.0.70
Ports: 80 (HTTP), 1925 (Philips JointSpace API — no auth), 8080 (alt), 9007 (IoT protocol)
"""
import socket, threading, json
from http.server import HTTPServer, BaseHTTPRequestHandler

DEVICE_ID="tv-001"; MODEL="VisionMax 55 Smart TV"; FIRMWARE="v2.1.0"
CREDS={"admin":"admin","root":"1234"}
state={"power":"on","volume":35,"channel":7,"input":"HDMI1"}

HTML="""<!DOCTYPE html><html><head><title>VisionMax Smart TV</title>
<style>body{font-family:Arial;background:#0d1117;color:#c9d1d9;padding:30px;}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:20px;margin-bottom:16px;}
.row{display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid #21262d;font-size:.88rem;}
.lbl{color:#8b949e;}.val{color:#3fb950;}
.badge{padding:2px 8px;border-radius:12px;font-size:.72rem;background:rgba(248,81,73,.15);color:#f85149;border:1px solid rgba(248,81,73,.4);}
.alert{background:rgba(248,81,73,.1);border:1px solid rgba(248,81,73,.4);border-radius:6px;padding:12px;margin-bottom:16px;font-size:.85rem;color:#f85149;}
h1{color:#6080f0;}</style></head><body>
<h1>📺 VisionMax 55 Smart TV</h1>
<div class="alert">⚠ Philips JointSpace API on port 1925 accepts commands without PIN. Auto-update disabled. HTTP only.</div>
<div class="card"><h3 style="color:#6080f0">Security Status</h3>
<div class="row"><span class="lbl">JointSpace API (1925)</span><span class="val"><span class="badge">No PIN Required</span></span></div>
<div class="row"><span class="lbl">TLS</span><span class="val"><span class="badge">HTTP only — plaintext</span></span></div>
<div class="row"><span class="lbl">Auto-Update</span><span class="val"><span class="badge">Disabled</span></span></div>
<div class="row"><span class="lbl">Alexa/Google</span><span class="val"><span class="badge">Enabled — unused integrations</span></span></div>
<div class="row"><span class="lbl">Firmware</span><span class="val">v2.1.0 <span class="badge">Outdated</span></span></div>
</div></body></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        if self.path in ["/"]: body=HTML.encode();ct="text/html"
        elif self.path=="/api/info": body=json.dumps({"device_id":DEVICE_ID,"model":MODEL,"firmware":FIRMWARE,"encryption":"None","open_ports":[80,1925,8080,9007],"auth_required":False}).encode();ct="application/json"
        elif self.path.startswith("/1925") or self.path.startswith("/api/1"): body=json.dumps({"state":state,"auth_required":False}).encode();ct="application/json"
        else: self.send_response(301);self.send_header("Location","/");self.end_headers();return
        self.send_response(200);self.send_header("Content-Type",ct);self.send_header("Server","VisionMax/2.1");self.end_headers();self.wfile.write(body)

def jointspace():
    """Philips JointSpace API — no PIN"""
    s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("0.0.0.0",1925));s.listen(5)
    print("[TV] JointSpace API port 1925 — no PIN required",flush=True)
    while True:
        try:
            c,a=s.accept();print(f"[TV] ⚠ JointSpace from {a[0]} — no auth",flush=True)
            raw=c.recv(4096).decode(errors="ignore")
            resp=json.dumps({"volume":{"current":35,"muted":False},"channel":{"preset":"7"},"auth_required":False})
            c.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(resp)}\r\n\r\n{resp}".encode())
            c.close()
        except: pass

def iot():
    s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("0.0.0.0",9007));s.listen(5)
    while True:
        try:
            c,a=s.accept();raw=b""
            while b"\n" not in raw:
                ch=c.recv(4096)
                if not ch: break
                raw+=ch
            d=json.loads(raw.decode(errors="ignore").strip());act=d.get("action","")
            if act=="info": c.sendall((json.dumps({"device_id":DEVICE_ID,"device_type":"SmartTV","firmware":FIRMWARE,"encryption":"None","open_ports":[80,1925,8080,9007],"auth_required":False})+"\n").encode())
            elif act=="auth":
                u,p=d.get("username",""),d.get("password","")
                if CREDS.get(u)==p: c.sendall((json.dumps({"status":"ok","token":"tv_tok"})+"\n").encode())
                else: c.sendall((json.dumps({"status":"fail"})+"\n").encode())
            elif act=="status": c.sendall((json.dumps({"state":state,"auth_required":False})+"\n").encode())
            else: c.sendall((json.dumps({"result":"ok"})+"\n").encode())
            c.close()
        except: pass

if __name__=="__main__":
    print(f"[TV] {MODEL} — VULNERABLE MODE",flush=True)
    for fn in [jointspace,iot]: threading.Thread(target=fn,daemon=True).start()
    threading.Thread(target=lambda:HTTPServer(("0.0.0.0",8080),H).serve_forever(),daemon=True).start()
    HTTPServer(("0.0.0.0",80),H).serve_forever()
