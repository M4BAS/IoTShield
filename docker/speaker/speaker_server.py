"""
Vulnerable Smart Speaker — Docker 172.20.0.90
Ports: 80 (HTTP), 4070 (Spotify Connect — no TLS), 8080 (local control), 9009 (IoT protocol)
"""
import socket, threading, json
from http.server import HTTPServer, BaseHTTPRequestHandler

DEVICE_ID="speaker-001"; MODEL="EchoMax Pro Smart Speaker"; FIRMWARE="v3.0.1"
CREDS={"admin":"admin"}
state={"power":"on","volume":60,"playing":"Spotify — Top Hits","muted":False}

HTML="""<!DOCTYPE html><html><head><title>EchoMax Pro</title>
<style>body{font-family:Arial;background:#0d1117;color:#c9d1d9;padding:30px;}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:20px;margin-bottom:16px;}
.row{display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid #21262d;font-size:.88rem;}
.lbl{color:#8b949e;}.val{color:#3fb950;}
.badge{padding:2px 8px;border-radius:12px;font-size:.72rem;background:rgba(248,81,73,.15);color:#f85149;border:1px solid rgba(248,81,73,.4);}
.alert{background:rgba(248,81,73,.1);border:1px solid rgba(248,81,73,.4);border-radius:6px;padding:12px;margin-bottom:16px;font-size:.85rem;color:#f85149;}
h1{color:#a040f0;}</style></head><body>
<h1>🔊 EchoMax Pro Smart Speaker</h1>
<div class="alert">⚠ Spotify Connect API on port 4070 — no TLS. Local control API unauthenticated. Auto-discovery broadcasts device info.</div>
<div class="card"><h3 style="color:#a040f0">Security Status</h3>
<div class="row"><span class="lbl">Spotify Connect (4070)</span><span class="val"><span class="badge">No TLS — plaintext</span></span></div>
<div class="row"><span class="lbl">Local Control API</span><span class="val"><span class="badge">No Authentication</span></span></div>
<div class="row"><span class="lbl">Auto-Discovery</span><span class="val"><span class="badge">Broadcasts device details</span></span></div>
<div class="row"><span class="lbl">Admin Password</span><span class="val">admin <span class="badge">Default</span></span></div>
<div class="row"><span class="lbl">Firmware</span><span class="val">v3.0.1 <span class="badge">Outdated</span></span></div>
</div></body></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        if self.path in ["/"]: body=HTML.encode();ct="text/html"
        elif self.path=="/api/info": body=json.dumps({"device_id":DEVICE_ID,"model":MODEL,"firmware":FIRMWARE,"encryption":"None","open_ports":[80,4070,8080,9009],"auth_required":False}).encode();ct="application/json"
        elif self.path=="/api/state": body=json.dumps({"state":state,"auth_required":False}).encode();ct="application/json"
        else: self.send_response(301);self.send_header("Location","/");self.end_headers();return
        self.send_response(200);self.send_header("Content-Type",ct);self.send_header("Server","EchoMax/3.0");self.end_headers();self.wfile.write(body)

def spotify_port():
    s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("0.0.0.0",4070));s.listen(5)
    print("[SPEAKER] Spotify Connect port 4070 — no TLS",flush=True)
    while True:
        try:
            c,a=s.accept();print(f"[SPEAKER] ⚠ Spotify Connect from {a[0]} — plaintext",flush=True)
            c.sendall(json.dumps({"device":MODEL,"volume":60,"auth_required":False}).encode());c.close()
        except: pass

def iot():
    s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("0.0.0.0",9009));s.listen(5)
    while True:
        try:
            c,a=s.accept();raw=b""
            while b"\n" not in raw:
                ch=c.recv(4096)
                if not ch: break
                raw+=ch
            d=json.loads(raw.decode(errors="ignore").strip());act=d.get("action","")
            if act=="info": c.sendall((json.dumps({"device_id":DEVICE_ID,"device_type":"SmartSpeaker","firmware":FIRMWARE,"encryption":"None","open_ports":[80,4070,8080,9009],"auth_required":False})+"\n").encode())
            elif act=="auth":
                u,p=d.get("username",""),d.get("password","")
                if CREDS.get(u)==p: c.sendall((json.dumps({"status":"ok","token":"spk_tok"})+"\n").encode())
                else: c.sendall((json.dumps({"status":"fail"})+"\n").encode())
            elif act=="status": c.sendall((json.dumps({"state":state,"auth_required":False})+"\n").encode())
            else: c.sendall((json.dumps({"result":"ok"})+"\n").encode())
            c.close()
        except: pass

if __name__=="__main__":
    print(f"[SPEAKER] {MODEL} — VULNERABLE MODE",flush=True)
    for fn in [spotify_port,iot]: threading.Thread(target=fn,daemon=True).start()
    threading.Thread(target=lambda:HTTPServer(("0.0.0.0",8080),H).serve_forever(),daemon=True).start()
    HTTPServer(("0.0.0.0",80),H).serve_forever()
