"""
Vulnerable IP Camera Simulator
- RTSP stream on port 554 (no authentication)
- HTTP admin panel on port 80 (default creds admin/admin)
- Telnet port 23 open
- No TLS anywhere
- Firmware v1.0.0
"""
import socket, threading, subprocess, os, time, signal, sys

DEVICE_ID   = "ipcam-001"
FIRMWARE    = "v1.0.0"
MODEL       = "SecureEye Pro 4K"
CREDENTIALS = [("admin","admin"),("root",""),("guest","guest")]

def log(msg):
    print(f"[CAMERA] {msg}", flush=True)

# ── Fake Telnet server (port 23) ──────────────────────────────────────────────
def telnet_server():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 23)); s.listen(5)
    log("Telnet listening on port 23 (INSECURE)")
    while True:
        try:
            conn, addr = s.accept()
            conn.sendall(b"\r\nSecureEye Pro 4K Camera\r\nLogin: ")
            data = conn.recv(1024)
            conn.sendall(b"Password: ")
            conn.recv(1024)
            conn.sendall(b"\r\nWelcome to SecureEye Shell\r\n# ")
            conn.close()
        except: pass

# ── Fake RTSP server (port 554) ───────────────────────────────────────────────
def rtsp_server():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 554)); s.listen(5)
    log("RTSP listening on port 554 (NO AUTHENTICATION)")
    while True:
        try:
            conn, addr = s.accept()
            log(f"RTSP connection from {addr[0]} - stream accessed WITHOUT authentication!")
            data = conn.recv(4096).decode(errors="ignore")
            if "OPTIONS" in data:
                conn.sendall(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY\r\n\r\n")
            elif "DESCRIBE" in data:
                sdp = (
                    "v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=SecureEye Live Feed\r\n"
                    "t=0 0\r\nm=video 0 RTP/AVP 96\r\n"
                    "a=rtpmap:96 H264/90000\r\na=control:trackID=0\r\n"
                )
                resp = (
                    f"RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Type: application/sdp\r\n"
                    f"Content-Length: {len(sdp)}\r\n\r\n{sdp}"
                )
                conn.sendall(resp.encode())
            elif "SETUP" in data:
                conn.sendall(b"RTSP/1.0 200 OK\r\nCSeq: 3\r\nSession: 12345678\r\nTransport: RTP/AVP;unicast\r\n\r\n")
            elif "PLAY" in data:
                conn.sendall(b"RTSP/1.0 200 OK\r\nCSeq: 4\r\nSession: 12345678\r\nRTP-Info: url=rtsp://0.0.0.0/live\r\n\r\n")
            conn.close()
        except: pass

# ── Main TCP server (port 9003) for IoT Shield scanner ───────────────────────
def iot_server():
    import json
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 9003)); s.listen(5)
    log("IoT protocol listening on port 9003")
    state = {"power":"on","recording":True,"motion_detected":False,"encryption":"None","secure":False}
    while True:
        try:
            conn, addr = s.accept()
            raw  = conn.recv(4096).decode(errors="ignore").strip()
            data = json.loads(raw)
            action = data.get("action","")
            if action == "info":
                conn.sendall(json.dumps({
                    "device_id":DEVICE_ID,"model":MODEL,
                    "firmware":FIRMWARE,"encryption":"None",
                    "ports_open":[23,80,554,8080,9003],
                    "auth_required":False
                }).encode())
            elif action == "auth":
                u,p = data.get("username",""), data.get("password","")
                if (u,p) in CREDENTIALS:
                    conn.sendall(json.dumps({"status":"ok","token":"abc123"}).encode())
                    log(f"⚠ Default credentials accepted: {u}/{p} from {addr[0]}")
                else:
                    conn.sendall(json.dumps({"status":"error","msg":"Invalid credentials"}).encode())
            elif action == "status":
                conn.sendall(json.dumps({"state":state,"auth_required":False}).encode())
            elif action == "get_motion_log":
                conn.sendall(json.dumps({
                    "log":["2026-03-10 08:12 Motion detected","2026-03-10 09:45 Motion detected"],
                    "auth_required":False
                }).encode())
            else:
                conn.sendall(json.dumps({"error":"unknown action"}).encode())
            conn.close()
        except: pass

if __name__ == "__main__":
    log(f"Starting {MODEL} ({DEVICE_ID}) - Firmware {FIRMWARE}")
    log("WARNING: Running in VULNERABLE mode - default credentials, no encryption")
    for fn in [telnet_server, rtsp_server, iot_server]:
        threading.Thread(target=fn, daemon=True).start()
    signal.pause()
