"""
Vulnerable Smart Doorbell — Docker 172.20.0.50
Ports: 80 (HTTP), 554 (RTSP no-auth), 8080 (alt), 9005 (IoT protocol)
"""
import socket, threading, json
from http.server import HTTPServer, BaseHTTPRequestHandler

DEVICE_ID = "doorbell-001"; MODEL = "RingGuard Pro Doorbell"; FIRMWARE = "v1.0.0"
CREDS = {"admin":"admin","root":"root"}
motion_log = [
    {"time":"2026-04-18 08:12","event":"Motion — visitor at door"},
    {"time":"2026-04-18 09:45","event":"Motion — delivery dropped"},
    {"time":"2026-04-18 14:30","event":"Button pressed"},
    {"time":"2026-04-18 18:55","event":"Motion — occupant returned"},
]
HTML = """<!DOCTYPE html><html><head><title>RingGuard Pro</title>
<style>body{font-family:Arial;background:#0d1117;color:#c9d1d9;padding:30px;}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:20px;margin-bottom:16px;}
.row{display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid #21262d;font-size:.88rem;}
.lbl{color:#8b949e;}.val{color:#3fb950;}
.badge{padding:2px 8px;border-radius:12px;font-size:.72rem;background:rgba(248,81,73,.15);color:#f85149;border:1px solid rgba(248,81,73,.4);}
.alert{background:rgba(248,81,73,.1);border:1px solid rgba(248,81,73,.4);border-radius:6px;padding:12px;margin-bottom:16px;font-size:.85rem;color:#f85149;}
h1{color:#e07040;}</style></head><body>
<h1>🔔 RingGuard Pro Video Doorbell</h1>
<div class="alert">⚠ Default credentials active. RTSP stream unauthenticated. Motion log public. No TLS.</div>
<div class="card"><h3 style="color:#e07040">Security Status</h3>
<div class="row"><span class="lbl">Admin Password</span><span class="val">admin <span class="badge">Default</span></span></div>
<div class="row"><span class="lbl">RTSP Auth</span><span class="val"><span class="badge">None — port 554 open</span></span></div>
<div class="row"><span class="lbl">TLS</span><span class="val"><span class="badge">Disabled</span></span></div>
<div class="row"><span class="lbl">Motion Log</span><span class="val"><span class="badge">Public — no login needed</span></span></div>
<div class="row"><span class="lbl">Firmware</span><span class="val">v1.0.0 <span class="badge">Outdated</span></span></div>
</div></body></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        if self.path in ["/","/"]:  body=HTML.encode(); ct="text/html"
        elif self.path=="/api/info": body=json.dumps({"device_id":DEVICE_ID,"model":MODEL,"firmware":FIRMWARE,"encryption":"None","open_ports":[80,554,8080,9005],"auth_required":False}).encode(); ct="application/json"
        elif self.path=="/api/motion": body=json.dumps({"log":motion_log,"auth_required":False}).encode(); ct="application/json"
        else: self.send_response(301);self.send_header("Location","/");self.end_headers();return
        self.send_response(200);self.send_header("Content-Type",ct);self.send_header("Server","RingGuard/1.0");self.end_headers();self.wfile.write(body)

def rtsp():
    s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("0.0.0.0",554));s.listen(5)
    print("[DOORBELL] RTSP port 554 open — no auth",flush=True)
    while True:
        try:
            c,a=s.accept();print(f"[DOORBELL] ⚠ RTSP from {a[0]} — no auth required",flush=True)
            c.sendall(b"RTSP/1.0 200 OK\r\nPublic: OPTIONS,DESCRIBE,SETUP,PLAY\r\n\r\n");c.close()
        except: pass

def iot():
    s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("0.0.0.0",9005));s.listen(5)
    while True:
        try:
            c,a=s.accept();raw=b""
            while b"\n" not in raw:
                ch=c.recv(4096)
                if not ch: break
                raw+=ch
            d=json.loads(raw.decode(errors="ignore").strip());act=d.get("action","")
            if act=="info": c.sendall((json.dumps({"device_id":DEVICE_ID,"device_type":"SmartDoorbell","firmware":FIRMWARE,"encryption":"None","open_ports":[80,554,8080,9005],"auth_required":False})+"\n").encode())
            elif act=="auth":
                u,p=d.get("username",""),d.get("password","")
                if CREDS.get(u)==p: c.sendall((json.dumps({"status":"ok","token":"db_tok"})+"\n").encode());print(f"[DOORBELL] ⚠ Creds: {u}/{p}",flush=True)
                else: c.sendall((json.dumps({"status":"fail"})+"\n").encode())
            elif act=="status": c.sendall((json.dumps({"state":{"recording":True},"auth_required":False})+"\n").encode())
            elif act=="command":
                if d.get("cmd")=="get_motion_log": c.sendall((json.dumps({"motion_log":motion_log,"auth_required":False})+"\n").encode())
                else: c.sendall((json.dumps({"result":"ok"})+"\n").encode())
            else: c.sendall((json.dumps({"error":"unknown"})+"\n").encode())
            c.close()
        except: pass

if __name__=="__main__":
    print(f"[DOORBELL] {MODEL} — VULNERABLE MODE",flush=True)
    for fn in [rtsp,iot]: threading.Thread(target=fn,daemon=True).start()
    threading.Thread(target=lambda:HTTPServer(("0.0.0.0",8080),H).serve_forever(),daemon=True).start()
    HTTPServer(("0.0.0.0",80),H).serve_forever()
