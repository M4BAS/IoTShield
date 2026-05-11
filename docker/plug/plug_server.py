"""
Vulnerable Smart Plug — Docker 172.20.0.60
Ports: 80 (HTTP), 9999 (TP-Link Kasa protocol unencrypted), 9006 (IoT protocol)
"""
import socket, threading, json
from http.server import HTTPServer, BaseHTTPRequestHandler

DEVICE_ID="plug-001"; MODEL="PowerSmart Wi-Fi Plug SP200"; FIRMWARE="v1.0.0"
CREDS={"admin":"admin","root":"root"}
state={"power":"on","watts":45.2,"total_kwh":12.7}

HTML="""<!DOCTYPE html><html><head><title>PowerSmart Plug</title>
<style>body{font-family:Arial;background:#0d1117;color:#c9d1d9;padding:30px;}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:20px;margin-bottom:16px;}
.row{display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid #21262d;font-size:.88rem;}
.lbl{color:#8b949e;}.val{color:#3fb950;}
.badge{padding:2px 8px;border-radius:12px;font-size:.72rem;background:rgba(248,81,73,.15);color:#f85149;border:1px solid rgba(248,81,73,.4);}
.alert{background:rgba(248,81,73,.1);border:1px solid rgba(248,81,73,.4);border-radius:6px;padding:12px;margin-bottom:16px;font-size:.85rem;color:#f85149;}
h1{color:#40a0f0;}</style></head><body>
<h1>🔌 PowerSmart Wi-Fi Plug SP200</h1>
<div class="alert">⚠ TP-Link Kasa protocol on port 9999 — XOR obfuscation only, NOT real encryption. Commands accepted without auth.</div>
<div class="card"><h3 style="color:#40a0f0">Security Status</h3>
<div class="row"><span class="lbl">Admin Password</span><span class="val">admin <span class="badge">Default</span></span></div>
<div class="row"><span class="lbl">Port 9999 (Kasa)</span><span class="val"><span class="badge">No Authentication</span></span></div>
<div class="row"><span class="lbl">Encryption</span><span class="val"><span class="badge">XOR only — trivially reversible</span></span></div>
<div class="row"><span class="lbl">Firmware Signing</span><span class="val"><span class="badge">Not Verified</span></span></div>
<div class="row"><span class="lbl">Firmware</span><span class="val">v1.0.0 <span class="badge">Outdated</span></span></div>
</div></body></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        if self.path in ["/"]: body=HTML.encode();ct="text/html"
        elif self.path=="/api/info": body=json.dumps({"device_id":DEVICE_ID,"model":MODEL,"firmware":FIRMWARE,"encryption":"None","open_ports":[80,9999,9006],"auth_required":False}).encode();ct="application/json"
        elif self.path=="/api/state": body=json.dumps({"state":state,"auth_required":False}).encode();ct="application/json"
        else: self.send_response(301);self.send_header("Location","/");self.end_headers();return
        self.send_response(200);self.send_header("Content-Type",ct);self.send_header("Server","PowerSmart/1.0");self.end_headers();self.wfile.write(body)

def kasa_server():
    """TP-Link Kasa protocol — XOR obfuscated, no real encryption"""
    s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("0.0.0.0",9999));s.listen(5)
    print("[PLUG] Kasa protocol port 9999 — no auth",flush=True)
    while True:
        try:
            c,a=s.accept();print(f"[PLUG] ⚠ Kasa command from {a[0]} — no auth required",flush=True)
            c.sendall(json.dumps({"system":{"get_sysinfo":{"relay_state":1,"alias":"PowerSmart Plug","model":MODEL}}}).encode())
            c.close()
        except: pass

def iot():
    s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("0.0.0.0",9006));s.listen(5)
    while True:
        try:
            c,a=s.accept();raw=b""
            while b"\n" not in raw:
                ch=c.recv(4096)
                if not ch: break
                raw+=ch
            d=json.loads(raw.decode(errors="ignore").strip());act=d.get("action","")
            if act=="info": c.sendall((json.dumps({"device_id":DEVICE_ID,"device_type":"SmartPlug","firmware":FIRMWARE,"encryption":"None","open_ports":[80,9999,9006],"auth_required":False})+"\n").encode())
            elif act=="auth":
                u,p=d.get("username",""),d.get("password","")
                if CREDS.get(u)==p: c.sendall((json.dumps({"status":"ok","token":"plug_tok"})+"\n").encode())
                else: c.sendall((json.dumps({"status":"fail"})+"\n").encode())
            elif act=="status": c.sendall((json.dumps({"state":state,"auth_required":False})+"\n").encode())
            elif act=="command":
                cmd=d.get("cmd","")
                if cmd=="power_on": state["power"]="on"
                elif cmd=="power_off": state["power"]="off"
                c.sendall((json.dumps({"result":"ok"})+"\n").encode())
            else: c.sendall((json.dumps({"error":"unknown"})+"\n").encode())
            c.close()
        except: pass

if __name__=="__main__":
    print(f"[PLUG] {MODEL} — VULNERABLE MODE",flush=True)
    for fn in [kasa_server,iot]: threading.Thread(target=fn,daemon=True).start()
    HTTPServer(("0.0.0.0",80),H).serve_forever()
