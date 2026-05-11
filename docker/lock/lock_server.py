"""
Vulnerable Smart Lock — Docker 172.20.0.80
Ports: 80 (HTTP), 443 (HTTPS self-signed), 8443 (alt HTTPS), 9008 (IoT protocol)
"""
import socket, threading, json
from http.server import HTTPServer, BaseHTTPRequestHandler

DEVICE_ID="lock-001"; MODEL="SecureBolt Pro Smart Lock"; FIRMWARE="v1.3.0"
CREDS={"admin":"admin","owner":"1234"}
state={"locked":True,"battery":72,"last_unlock":"2026-04-18 18:55"}

HTML="""<!DOCTYPE html><html><head><title>SecureBolt Pro</title>
<style>body{font-family:Arial;background:#0d1117;color:#c9d1d9;padding:30px;}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:20px;margin-bottom:16px;}
.row{display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid #21262d;font-size:.88rem;}
.lbl{color:#8b949e;}.val{color:#3fb950;}
.badge{padding:2px 8px;border-radius:12px;font-size:.72rem;background:rgba(248,81,73,.15);color:#f85149;border:1px solid rgba(248,81,73,.4);}
.alert{background:rgba(248,81,73,.1);border:1px solid rgba(248,81,73,.4);border-radius:6px;padding:12px;margin-bottom:16px;font-size:.85rem;color:#f85149;}
h1{color:#f0c040;}</style></head><body>
<h1>🔒 SecureBolt Pro Smart Lock</h1>
<div class="alert">⚠ Self-signed TLS cert. No rate limiting on PIN attempts — brute force possible. Bluetooth window too long.</div>
<div class="card"><h3 style="color:#f0c040">Security Status</h3>
<div class="row"><span class="lbl">TLS Certificate</span><span class="val"><span class="badge">Self-Signed — unverified</span></span></div>
<div class="row"><span class="lbl">PIN Rate Limiting</span><span class="val"><span class="badge">None — brute force possible</span></span></div>
<div class="row"><span class="lbl">Bluetooth Window</span><span class="val"><span class="badge">5 minutes — too long</span></span></div>
<div class="row"><span class="lbl">Admin Password</span><span class="val">admin <span class="badge">Default</span></span></div>
<div class="row"><span class="lbl">Firmware</span><span class="val">v1.3.0 <span class="badge">Outdated</span></span></div>
</div></body></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        if self.path in ["/"]: body=HTML.encode();ct="text/html"
        elif self.path=="/api/info": body=json.dumps({"device_id":DEVICE_ID,"model":MODEL,"firmware":FIRMWARE,"encryption":"TLS-self-signed","open_ports":[80,443,8443,9008],"auth_required":True,"rate_limiting":False}).encode();ct="application/json"
        elif self.path=="/api/state": body=json.dumps({"state":state,"auth_required":False}).encode();ct="application/json"
        else: self.send_response(301);self.send_header("Location","/");self.end_headers();return
        self.send_response(200);self.send_header("Content-Type",ct);self.send_header("Server","SecureBolt/1.3");self.end_headers();self.wfile.write(body)

def iot():
    s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("0.0.0.0",9008));s.listen(5)
    while True:
        try:
            c,a=s.accept();raw=b""
            while b"\n" not in raw:
                ch=c.recv(4096)
                if not ch: break
                raw+=ch
            d=json.loads(raw.decode(errors="ignore").strip());act=d.get("action","")
            if act=="info": c.sendall((json.dumps({"device_id":DEVICE_ID,"device_type":"SmartLock","firmware":FIRMWARE,"encryption":"TLS-self-signed","open_ports":[80,443,8443,9008],"auth_required":True,"rate_limiting":False})+"\n").encode())
            elif act=="auth":
                u,p=d.get("username",""),d.get("password","")
                if CREDS.get(u)==p: c.sendall((json.dumps({"status":"ok","token":"lock_tok"})+"\n").encode())
                else: c.sendall((json.dumps({"status":"fail"})+"\n").encode())
            elif act=="status": c.sendall((json.dumps({"state":state})+"\n").encode())
            else: c.sendall((json.dumps({"result":"ok"})+"\n").encode())
            c.close()
        except: pass

if __name__=="__main__":
    print(f"[LOCK] {MODEL} — VULNERABLE MODE",flush=True)
    threading.Thread(target=iot,daemon=True).start()
    HTTPServer(("0.0.0.0",80),H).serve_forever()
