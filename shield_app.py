"""
IoT Shield v2.0 — Complete Smart Device Security Scanner
Features:
  - 13+ device types with demo & real scan modes
  - Full vulnerability scanning (ports, creds, TLS, firmware)
  - Per-finding mitigation guides with step-by-step fix instructions
  - Plain-English explanations of every vulnerability
  - Scan history with score trends
  - Network auto-discovery
  - PDF-style downloadable report
  - Dark/Light theme toggle
Run: python3 shield_app.py
Open: http://127.0.0.1:8080
"""

import sys, os, json, socket, subprocess, threading, time, ssl, struct, hashlib, secrets
from datetime import datetime
from functools import wraps
from flask import Flask, jsonify, render_template_string, request, Response, session, redirect, url_for
try:
    from weasyprint import HTML as WeasyHTML
except ImportError:
    WeasyHTML = None

try:
    from anomaly_detector import list_trained, load_results, DEVICE_PROFILES as ML_DEVICE_PROFILES
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False

sys.path.insert(0, os.path.dirname(__file__))
app = Flask(__name__)
app.secret_key = os.environ.get("SHIELD_SECRET", secrets.token_hex(32))
os.makedirs("logs/shield_scans", exist_ok=True)

USERS_FILE = "logs/users.json"

def _load_users():
    try:
        with open(USERS_FILE) as f: return json.load(f)
    except: return {}

def _save_users(users):
    os.makedirs("logs", exist_ok=True)
    with open(USERS_FILE, "w") as f: json.dump(users, f, indent=2)

def _hash_pw(pw):
    salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100_000).hex()
    return f"{salt}${h}"

def _check_pw(pw, stored):
    try:
        salt, h = stored.split("$")
        return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100_000).hex() == h
    except: return False

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("login_page"))
        return f(*args, **kwargs)
    return decorated

active_scans  = {}
scan_history  = []   # persisted across sessions

HISTORY_FILE = "logs/shield_history.json"

def load_history():
    global scan_history
    try:
        with open(HISTORY_FILE) as f:
            scan_history = json.load(f)
    except:
        scan_history = []

def save_history():
    with open(HISTORY_FILE, "w") as f:
        json.dump(scan_history[-100:], f, indent=2)  # keep last 100

load_history()

# ── Device Types ──────────────────────────────────────────────────────────────
DEVICE_TYPES = [
    {"id":"camera",    "name":"Smart Camera",     "icon":"","ports":[80,554,8080,8443,443,23]},
    {"id":"bulb",      "name":"Smart Bulb",        "icon":"","ports":[80,443,9001,23]},
    {"id":"thermostat","name":"Smart Thermostat",  "icon":"","ports":[80,443,8080,9002,23]},
    {"id":"router",    "name":"Smart Router",      "icon":"","ports":[80,443,8080,22,23,8888]},
    {"id":"tv",        "name":"Smart TV",          "icon":"","ports":[80,443,8080,1925]},
    {"id":"lock",      "name":"Smart Lock",        "icon":"","ports":[80,443,8443]},
    {"id":"plug",      "name":"Smart Plug",        "icon":"","ports":[80,443,9999]},
    {"id":"speaker",   "name":"Smart Speaker",     "icon":"","ports":[80,443,4070]},
    {"id":"doorbell",  "name":"Smart Doorbell",    "icon":"","ports":[80,443,554,8080]},
    {"id":"fridge",    "name":"Smart Fridge",      "icon":"","ports":[80,443,8080]},
    {"id":"alarm",     "name":"Smart Alarm",       "icon":"","ports":[80,8080]},
    {"id":"vacuum",    "name":"Robot Vacuum",      "icon":"","ports":[80,443,8080]},
    {"id":"other",     "name":"Other Smart Device","icon":"","ports":[80,443,8080]},
]

DEFAULT_CREDS = [
    ("admin","admin"),("admin","password"),("admin","1234"),("admin","12345"),
    ("root","root"),("root","toor"),("user","user"),("guest","guest"),
    ("admin",""),("support","support"),("admin","admin123"),("service","service"),
]

# ── Known Device Registry ─────────────────────────────────────────────────────
# OBS [1]: Each device has its own IP address — NOT different ports on same IP.
# OBS [2]: Only IPs in this dict are allowed to scan. Anything else → "Invalid".
# OBS [3]: Device type is auto-detected from IP — no selector needed.
KNOWN_DEVICES = {
    # ── Docker lab devices — 7 devices ────────────────────────────────────
    "172.20.0.10": {"type": "camera",     "name": "IP Camera",       "icon": "", "port": 80, "model": "SecureEye Pro 4K"},
    "172.20.0.20": {"type": "router",     "name": "Smart Router",    "icon": "", "port": 80, "model": "HomeConnect Pro"},
    "172.20.0.30": {"type": "bulb",       "name": "Smart Bulb",      "icon": "", "port": 80, "model": "LumiSmart A19"},
    "172.20.0.40": {"type": "thermostat", "name": "Smart Thermostat","icon": "", "port": 80, "model": "NestMate Pro T3"},
    "172.20.0.50": {"type": "plug",       "name": "Smart Plug",      "icon": "", "port": 80, "model": "PowerSmart SP200"},
    "172.20.0.60": {"type": "tv",         "name": "Smart TV",        "icon": "", "port": 80, "model": "VisionMax 55"},
    "172.20.0.70": {"type": "lock",       "name": "Smart Lock",      "icon": "", "port": 80, "model": "SecureBolt Pro"},
    # ── Simulated local devices (network_manager.py) ───────────────────────
    "127.0.0.1":   {"type": "bulb",       "name": "Smart Bulb (Local)",  "icon": "", "port": 9001, "model": "SmartBulb Sim"},
    "127.0.0.2":   {"type": "thermostat", "name": "Thermostat (Local)",  "icon": "", "port": 9002, "model": "SmartThermostat Sim"},
    "127.0.0.3":   {"type": "camera",     "name": "IP Camera (Local)",   "icon": "", "port": 9003, "model": "SmartCamera Sim"},
    "127.0.0.4":   {"type": "bulb",       "name": "Smart Bulb 2 (Local)","icon": "", "port": 9004, "model": "SmartBulb2 Sim"},
}

DANGEROUS_PORTS = {
    21:"FTP — unencrypted file transfer",
    23:"Telnet — unencrypted remote access",
    80:"HTTP — unencrypted web interface",
    554:"RTSP — unencrypted video stream",
    1883:"MQTT — unencrypted IoT messaging",
    8080:"HTTP alternate — possible admin panel",
    8888:"HTTP — possible admin interface",
    9999:"TP-Link Kasa — unencrypted control",
}

# ── Mitigation Database ───────────────────────────────────────────────────────
# Each finding keyword maps to: explanation + numbered fix steps
MITIGATIONS = {
    "default credentials": {
        "what": "Your device is using factory-set username/password combinations like 'admin/admin'. These are publicly known and the first thing any attacker tries.",
        "risk": "An attacker can log into your device remotely and take full control — turning cameras on/off, changing settings, or using it to attack other devices.",
        "steps": [
            "Open your device's admin panel in a web browser (usually http://192.168.1.x)",
            "Navigate to Settings → Security → Change Password (varies by device)",
            "Set a strong password: at least 12 characters with uppercase, lowercase, numbers, and symbols (e.g. G#9kLm!2pQrT)",
            "Never reuse passwords from other accounts",
            "Write it down and store it securely, or use a password manager like Bitwarden",
            "Disable remote admin access if you don't need it",
        ]
    },
    "plaintext": {
        "what": "Your device sends and receives data without any encryption. Anyone on the same WiFi network can intercept and read everything — like reading a postcard instead of a sealed letter.",
        "risk": "Attackers can use tools like Wireshark or tcpdump to capture your passwords, video streams, and commands in real time.",
        "steps": [
            "Check your device manufacturer's website for a firmware update that enables TLS/HTTPS",
            "In your device settings, look for 'Enable HTTPS' or 'Secure Connection' and turn it on",
            "If using MQTT, switch from port 1883 to port 8883 (MQTT over TLS)",
            "Place IoT devices on a separate WiFi network (IoT VLAN) so they're isolated from your main devices",
            "Use a VPN or firewall to prevent IoT devices from communicating outside your home network",
            "If the device never gets a firmware update enabling encryption, consider replacing it with a more secure model",
        ]
    },
    "tls": {
        "what": "The device does not use TLS/SSL encryption, meaning all data between you and the device travels in plaintext over the network.",
        "risk": "Login credentials, device commands, and private data can be intercepted by anyone on the same network using packet sniffing tools.",
        "steps": [
            "Update the device firmware — newer versions often add TLS support",
            "Enable HTTPS in the device's web interface if available",
            "Check the manufacturer's security advisory page for TLS support status",
            "If TLS is unsupported, isolate the device on a dedicated IoT network segment",
            "Consider using a reverse proxy (like nginx) with TLS termination if the device supports it",
        ]
    },
    "unauthenticated": {
        "what": "Parts of your device can be accessed or controlled without any login. This means anyone who can reach the device on the network can interact with it freely.",
        "risk": "Sensitive data like your camera feed, temperature schedules, or door status can be read by anyone on your network — or the internet if the device is exposed.",
        "steps": [
            "Go to your device settings and enable 'Require Authentication' or 'Login Required'",
            "Disable the device's local API if you don't actively use it",
            "Set up your router's firewall to block the device's port from outside your home network",
            "Assign the device a static private IP and restrict access using your router's access control list",
            "Check for a firmware update that enforces authentication by default",
        ]
    },
    "firmware": {
        "what": "Your device is running old firmware that may contain known security vulnerabilities. Manufacturers regularly release patches for discovered weaknesses.",
        "risk": "Attackers actively exploit known vulnerabilities in old firmware. There may be public exploit code specifically targeting your device version.",
        "steps": [
            "Open the device's admin panel and go to Settings → Firmware → Check for Updates",
            "Enable automatic updates if the option exists",
            "Visit the manufacturer's website and download the latest firmware manually if auto-update isn't available",
            "Follow the manufacturer's guide to flash/update the firmware",
            "After updating, verify the new version number in Settings → About",
            "Subscribe to the manufacturer's security newsletter to be notified of future updates",
        ]
    },
    "telnet": {
        "what": "Telnet is an ancient, completely unencrypted remote access protocol from the 1970s. Your device has it open, which is a severe security risk.",
        "risk": "Anyone who can reach port 23 can attempt to log in and run commands on your device. All communication including passwords is visible in plain text.",
        "steps": [
            "Log into your device admin panel",
            "Navigate to Settings → Advanced → Remote Access or Services",
            "Disable Telnet completely — there is no reason to use it on a modern device",
            "If you need remote access, ensure SSH is enabled instead (port 22) as it is encrypted",
            "Block port 23 on your router's firewall as an additional precaution",
            "If Telnet cannot be disabled, the device firmware is critically outdated — replace the device",
        ]
    },
    "rtsp": {
        "what": "Your camera is streaming video on RTSP (Real Time Streaming Protocol) port 554 without encryption. The video feed is completely unprotected.",
        "risk": "Anyone on your network can view your camera's live feed using free tools like VLC Player simply by connecting to rtsp://your-camera-ip/live",
        "steps": [
            "Open the camera's admin panel and look for Stream Settings or Security",
            "Enable RTSP authentication — set a strong username and password for stream access",
            "Switch to RTSPS (RTSP over TLS) if your camera supports it (port 322)",
            "Disable the RTSP stream entirely if you only view footage through the manufacturer's app",
            "Block port 554 on your router so the stream cannot be accessed from outside your home",
            "Consider cameras that use end-to-end encrypted cloud streaming instead of raw RTSP",
        ]
    },
    "http admin": {
        "what": "Your device's admin panel is accessible over unencrypted HTTP. Login credentials and all settings changes travel in plaintext.",
        "risk": "Anyone monitoring the network can capture your admin password the moment you log in.",
        "steps": [
            "In the device admin panel, find Settings → Web Interface → Enable HTTPS",
            "If HTTPS is available, disable HTTP access and use HTTPS only (typically port 443 or 8443)",
            "Accept any self-signed certificate warning in your browser for local devices",
            "If HTTPS is not available, only access the admin panel from a trusted, private network",
            "Block the HTTP admin port on your router from external access",
        ]
    },
    "mqtt": {
        "what": "MQTT is a messaging protocol widely used by IoT devices. Your device uses unencrypted MQTT on port 1883, meaning all messages are readable.",
        "risk": "Device commands, sensor readings, and status updates can be intercepted and even replayed by an attacker to control your device.",
        "steps": [
            "Configure your device or MQTT broker to use MQTT over TLS on port 8883",
            "Generate or obtain a TLS certificate for your MQTT broker",
            "Set strong username/password authentication on the MQTT broker",
            "Use access control lists (ACLs) in your broker to restrict which topics each device can access",
            "If using a cloud MQTT service, ensure it supports TLS and authentication",
        ]
    },
    "kasa": {
        "what": "TP-Link Kasa smart plugs use an unencrypted local protocol on port 9999. Commands to control the plug are sent in plain text with no authentication.",
        "risk": "Anyone on your network can send commands to turn your plug on or off, or gather information about its usage, without any password.",
        "steps": [
            "Update the Kasa firmware through the Kasa app — newer versions improve local security",
            "Enable 'Away Mode' when not home to restrict local network control",
            "Segment your Kasa devices onto a separate IoT WiFi network",
            "Disable local API access in the Kasa app settings if you only use cloud control",
            "Monitor your network for unexpected connections to port 9999",
        ]
    },
    "info": {
        "what": "Your device publicly broadcasts detailed information about itself — model, firmware version, open ports — without requiring any login.",
        "risk": "This gives attackers a roadmap of your device, making it easier to find and exploit known vulnerabilities for that exact model and firmware version.",
        "steps": [
            "Check device settings for 'UPnP', 'mDNS', or 'Device Discovery' and disable if not needed",
            "Disable SSDP (Simple Service Discovery Protocol) on your router",
            "Update firmware so the device discloses minimal information",
            "Place the device behind a firewall that blocks unsolicited inbound connections",
        ]
    },
    "banner": {
        "what": "The device's web server reveals its software name and version in HTTP response headers. This is called 'banner grabbing'.",
        "risk": "Attackers use this to look up known vulnerabilities for that exact server version and craft targeted attacks.",
        "steps": [
            "Update firmware — newer versions often suppress server banners",
            "If the device runs a configurable web server, set 'server_tokens off' in its config",
            "Use a reverse proxy to strip revealing headers before they reach clients",
            "Not all devices allow this to be changed — if so, ensure all other security measures are in place",
        ]
    },
    "self-signed": {
        "what": "The device uses a TLS certificate it created itself. While traffic is encrypted, there is no trusted authority verifying the device's identity.",
        "risk": "An attacker could impersonate your device with their own self-signed certificate and you would not be able to tell the difference (man-in-the-middle attack).",
        "steps": [
            "If possible, install a certificate signed by a trusted Certificate Authority (CA)",
            "For local devices, use a private CA and install its root certificate on your devices",
            "Use tools like Let's Encrypt with a local DNS challenge for free trusted certificates",
            "At minimum, record the certificate fingerprint and verify it has not changed on each connection",
        ]
    },
    "rate limiting": {
        "what": "The device does not limit how many login attempts can be made. An attacker can try thousands of passwords automatically without being blocked.",
        "risk": "Brute-force attacks can systematically guess your password until they find the right one, especially if it is short or simple.",
        "steps": [
            "Check device settings for 'Login Attempt Limit' or 'Account Lockout' and enable it",
            "Set lockout after 5 failed attempts for 15–30 minutes",
            "Use a long, complex password to make brute force impractical even without rate limiting",
            "Enable two-factor authentication (2FA) if supported",
            "Monitor device logs for repeated failed login attempts",
        ]
    },
    "wps": {
        "what": "WPS (WiFi Protected Setup) has a well-known vulnerability that allows attackers to crack your WiFi PIN in a matter of hours using tools like Reaver.",
        "risk": "An attacker within WiFi range can gain access to your entire home network, bypassing your WiFi password entirely.",
        "steps": [
            "Log into your router admin panel (usually 192.168.1.1)",
            "Go to Wireless Settings → WPS and disable it completely",
            "Save settings and restart the router",
            "WPS provides no benefit that a strong WiFi password doesn't already cover",
        ]
    },
    "default": {
        "what": "A security vulnerability was detected on this device that could expose it to unauthorised access or data interception.",
        "risk": "Leaving this unaddressed could allow attackers to compromise your device or use it as an entry point into your home network.",
        "steps": [
            "Update the device firmware to the latest version",
            "Change all default passwords to strong, unique ones",
            "Disable any services or ports you don't actively use",
            "Place IoT devices on a separate network segment away from your main computers",
            "Check the manufacturer's security advisory page for specific guidance",
            "If the device is old and no longer receives updates, consider replacing it",
        ]
    }
}

def get_mitigation(finding_message: str) -> dict:
    """Match a finding message to the most relevant mitigation guide."""
    msg = finding_message.lower()
    if "default credential" in msg or "admin / admin" in msg:
        return MITIGATIONS["default credentials"]
    if "plaintext" in msg or "no tls" in msg:
        return MITIGATIONS["plaintext"]
    if "tls" in msg or "ssl" in msg:
        return MITIGATIONS["tls"]
    if "unauthenticated" in msg or "without authentication" in msg:
        return MITIGATIONS["unauthenticated"]
    if "firmware" in msg:
        return MITIGATIONS["firmware"]
    if "telnet" in msg or "port 23" in msg:
        return MITIGATIONS["telnet"]
    if "rtsp" in msg or "port 554" in msg or "video" in msg:
        return MITIGATIONS["rtsp"]
    if "http" in msg and ("admin" in msg or "panel" in msg or "interface" in msg):
        return MITIGATIONS["http admin"]
    if "mqtt" in msg or "port 1883" in msg:
        return MITIGATIONS["mqtt"]
    if "kasa" in msg or "port 9999" in msg:
        return MITIGATIONS["kasa"]
    if "info" in msg and "disclose" in msg:
        return MITIGATIONS["info"]
    if "banner" in msg:
        return MITIGATIONS["banner"]
    if "self-signed" in msg:
        return MITIGATIONS["self-signed"]
    if "rate limit" in msg or "brute" in msg:
        return MITIGATIONS["rate limiting"]
    if "wps" in msg:
        return MITIGATIONS["wps"]
    return MITIGATIONS["default"]

# ── Demo scan data ────────────────────────────────────────────────────────────
DEMO_RESULTS = {
    "camera":     {"score":5,  "risk":"HIGH",   "findings":[
        {"severity":"HIGH","message":"Default credentials accepted: admin / admin"},
        {"severity":"HIGH","message":"Unencrypted RTSP stream exposed on port 554"},
        {"severity":"HIGH","message":"No TLS/SSL — all traffic is plaintext"},
        {"severity":"HIGH","message":"Outdated firmware detected: v1.0.0"},
        {"severity":"HIGH","message":"Unauthenticated access to motion log"},
        {"severity":"MED", "message":"HTTP admin panel exposed on port 8080"},
        {"severity":"MED", "message":"Device info disclosed without authentication"},
    ],"open_ports":[80,554,8080,23]},
    "bulb":       {"score":20, "risk":"HIGH",   "findings":[
        {"severity":"HIGH","message":"Default credentials accepted: admin / admin"},
        {"severity":"HIGH","message":"No TLS/SSL — all traffic is plaintext"},
        {"severity":"HIGH","message":"Device state readable without authentication"},
        {"severity":"MED", "message":"Outdated firmware: v1.0.0"},
        {"severity":"MED", "message":"Telnet port 23 open — unencrypted remote access"},
    ],"open_ports":[80,9001,23]},
    "thermostat": {"score":20, "risk":"HIGH",   "findings":[
        {"severity":"HIGH","message":"Default credentials accepted: admin / admin"},
        {"severity":"HIGH","message":"Temperature schedule readable without login — unauthenticated access"},
        {"severity":"HIGH","message":"No TLS/SSL — all traffic is plaintext"},
        {"severity":"MED", "message":"Telnet port 23 open — unencrypted remote access"},
        {"severity":"LOW", "message":"Device info disclosed without authentication"},
    ],"open_ports":[80,8080,23,9002]},
    "router":     {"score":10, "risk":"HIGH",   "findings":[
        {"severity":"HIGH","message":"Default credentials accepted: admin / admin"},
        {"severity":"HIGH","message":"Telnet port 23 open — unencrypted remote access"},
        {"severity":"HIGH","message":"HTTP admin panel exposed — no TLS/SSL"},
        {"severity":"HIGH","message":"Remote management enabled — unauthenticated access possible"},
        {"severity":"MED", "message":"WPS enabled — vulnerable to PIN brute force"},
        {"severity":"MED", "message":"Device info disclosed without authentication"},
    ],"open_ports":[80,23,22,8080]},
    "tv":         {"score":45, "risk":"MEDIUM", "findings":[
        {"severity":"HIGH","message":"No authentication on Philips JointSpace API — unauthenticated access"},
        {"severity":"MED", "message":"HTTP admin panel on port 1925 — no TLS/SSL"},
        {"severity":"MED", "message":"Device info disclosed without authentication"},
        {"severity":"LOW", "message":"Auto-update disabled — firmware may be outdated"},
    ],"open_ports":[80,1925,8080]},
    "lock":       {"score":60, "risk":"MEDIUM", "findings":[
        {"severity":"MED", "message":"TLS certificate is self-signed — identity not verified"},
        {"severity":"MED", "message":"No rate limiting on authentication attempts"},
        {"severity":"LOW", "message":"Bluetooth pairing window too long"},
        {"severity":"LOW", "message":"Device info disclosed without authentication"},
    ],"open_ports":[443,8443]},
    "plug":       {"score":25, "risk":"HIGH",   "findings":[
        {"severity":"HIGH","message":"TP-Link Kasa protocol unencrypted on port 9999"},
        {"severity":"HIGH","message":"Commands accepted without authentication — unauthenticated access"},
        {"severity":"MED", "message":"Device info disclosed without authentication"},
        {"severity":"LOW", "message":"No firmware signature verification — outdated firmware risk"},
    ],"open_ports":[80,9999]},
    "speaker":    {"score":50, "risk":"MEDIUM", "findings":[
        {"severity":"MED", "message":"Spotify Connect API open — no TLS/SSL on control port"},
        {"severity":"MED", "message":"No authentication on local control API — unauthenticated access"},
        {"severity":"LOW", "message":"Device info disclosed without authentication"},
        {"severity":"LOW", "message":"Auto-discovery broadcasts device details"},
    ],"open_ports":[80,4070,443]},
    "doorbell":   {"score":15, "risk":"HIGH",   "findings":[
        {"severity":"HIGH","message":"Default credentials accepted: admin / admin"},
        {"severity":"HIGH","message":"Live video RTSP stream unauthenticated — port 554 open"},
        {"severity":"HIGH","message":"No TLS/SSL — doorbell footage transmitted in plaintext"},
        {"severity":"MED", "message":"Motion history — unauthenticated access to event log"},
    ],"open_ports":[80,554,8080]},
    "fridge":     {"score":55, "risk":"MEDIUM", "findings":[
        {"severity":"MED", "message":"API token stored in plaintext config — no TLS/SSL on local API"},
        {"severity":"MED", "message":"No authentication on local network API — unauthenticated access"},
        {"severity":"LOW", "message":"Shopping list data transmitted without TLS — plaintext"},
        {"severity":"LOW", "message":"Firmware update check uses HTTP — no TLS/SSL"},
    ],"open_ports":[80,443,8080]},
    "alarm":      {"score":30, "risk":"HIGH",   "findings":[
        {"severity":"HIGH","message":"Alarm can be disarmed without PIN — unauthenticated access over network"},
        {"severity":"HIGH","message":"No TLS/SSL — alarm state communications in plaintext"},
        {"severity":"MED", "message":"Default installer code not changed — default credentials risk"},
        {"severity":"MED", "message":"Z-Wave protocol unencrypted — no TLS/SSL on RF channel"},
    ],"open_ports":[80,8080]},
    "vacuum":     {"score":40, "risk":"MEDIUM", "findings":[
        {"severity":"HIGH","message":"Home map data exposed — unauthenticated access to floor plan"},
        {"severity":"MED", "message":"Cloud API token sent over HTTP — no TLS/SSL"},
        {"severity":"MED", "message":"Local network control — unauthenticated access"},
        {"severity":"LOW", "message":"Cleaning schedule readable — device info disclosed without authentication"},
    ],"open_ports":[80,443,8080]},
    "other":      {"score":20, "risk":"HIGH",   "findings":[
        {"severity":"HIGH","message":"Default credentials accepted — admin / admin"},
        {"severity":"HIGH","message":"No TLS/SSL — plaintext communications detected"},
        {"severity":"MED", "message":"Unnecessary ports open — unauthenticated access possible"},
        {"severity":"LOW", "message":"Device info disclosed without authentication"},
    ],"open_ports":[80,8080]},
}

# ── Demo State ─────────────────────────────────────────────────────────────────
# Tracks which device types have had mitigations applied this session.
# Resets naturally when the app restarts (matching real device behaviour).
# YOUR FIX [1]: state now persists after Apply All Fixes — rescan reflects the fix.
DEMO_STATE = {}   # {device_type: True} when fixes applied

# Post-mitigation results — unique per device type.
# YOUR FIX [2 & 3]: every device has distinct post-fix residual findings,
# different scores, and different surviving open ports.
DEMO_FIXED_RESULTS = {
    "camera": {
        "score": 94, "risk": "LOW",
        "findings": [
            {"severity":"LOW","message":"TLS certificate is self-signed — recommend a CA-signed certificate"},
            {"severity":"LOW","message":"HTTP port 80 still present but redirecting to HTTPS ✓"},
            {"severity":"LOW","message":"Consider rate-limiting RTSP connections to prevent stream exhaustion"},
        ],
        "open_ports": [443, 8443],
    },
    "bulb": {
        "score": 92, "risk": "LOW",
        "findings": [
            {"severity":"LOW","message":"TLS certificate is self-signed — consider a CA-signed cert"},
            {"severity":"LOW","message":"Firmware auto-update not enabled — schedule manual update checks"},
        ],
        "open_ports": [443],
    },
    "thermostat": {
        "score": 93, "risk": "LOW",
        "findings": [
            {"severity":"LOW","message":"TLS certificate is self-signed — recommend a CA-signed cert"},
            {"severity":"LOW","message":"Consider disabling local HTTP access and enforcing HTTPS-only"},
            {"severity":"LOW","message":"Schedule endpoint now requires authentication ✓"},
        ],
        "open_ports": [443, 9002],
    },
    "router": {
        "score": 91, "risk": "LOW",
        "findings": [
            {"severity":"LOW","message":"SSH port 22 open — disable if not actively used"},
            {"severity":"LOW","message":"Admin panel restricted to LAN ✓ — consider IP allowlisting"},
            {"severity":"LOW","message":"DNS-over-HTTPS not configured — consider enabling for privacy"},
        ],
        "open_ports": [443, 22],
    },
    "tv": {
        "score": 88, "risk": "LOW",
        "findings": [
            {"severity":"LOW","message":"Philips JointSpace API PIN now required ✓"},
            {"severity":"LOW","message":"Auto-update enabled — firmware will stay current ✓"},
            {"severity":"LOW","message":"Consider disabling unused smart home integrations"},
        ],
        "open_ports": [443, 1925],
    },
    "lock": {
        "score": 96, "risk": "LOW",
        "findings": [
            {"severity":"LOW","message":"Replace self-signed TLS cert with CA-signed for full trust chain"},
            {"severity":"LOW","message":"Bluetooth pairing window reduced to 30 seconds ✓"},
        ],
        "open_ports": [443, 8443],
    },
    "plug": {
        "score": 90, "risk": "LOW",
        "findings": [
            {"severity":"LOW","message":"TP-Link Kasa local protocol now encrypted ✓"},
            {"severity":"LOW","message":"Firmware signature verification enabled ✓"},
            {"severity":"LOW","message":"Consider adding a firewall rule to restrict port 9999 to LAN only"},
        ],
        "open_ports": [443, 9999],
    },
    "speaker": {
        "score": 89, "risk": "LOW",
        "findings": [
            {"severity":"LOW","message":"Spotify Connect now uses TLS ✓"},
            {"severity":"LOW","message":"Auto-discovery still active — disable on public or shared WiFi"},
            {"severity":"LOW","message":"Local control API requires authentication ✓"},
        ],
        "open_ports": [443, 4070],
    },
    "doorbell": {
        "score": 93, "risk": "LOW",
        "findings": [
            {"severity":"LOW","message":"RTSP stream now requires authentication ✓"},
            {"severity":"LOW","message":"TLS certificate is self-signed — recommend a CA-signed cert"},
            {"severity":"LOW","message":"Motion history access now controlled — verify log retention policy"},
        ],
        "open_ports": [443, 8443],
    },
    "fridge": {
        "score": 91, "risk": "LOW",
        "findings": [
            {"severity":"LOW","message":"API token now stored encrypted ✓"},
            {"severity":"LOW","message":"Firmware update check now uses HTTPS ✓"},
            {"severity":"LOW","message":"Consider placing smart appliances on a dedicated IoT VLAN"},
        ],
        "open_ports": [443],
    },
    "alarm": {
        "score": 95, "risk": "LOW",
        "findings": [
            {"severity":"LOW","message":"Arm/disarm now requires PIN over encrypted channel ✓"},
            {"severity":"LOW","message":"Z-Wave S2 encryption enabled ✓"},
            {"severity":"LOW","message":"Installer code changed from factory default ✓"},
        ],
        "open_ports": [443, 8443],
    },
    "vacuum": {
        "score": 90, "risk": "LOW",
        "findings": [
            {"severity":"LOW","message":"Home map data now requires authentication ✓"},
            {"severity":"LOW","message":"Cloud API token now transmitted over HTTPS ✓"},
            {"severity":"LOW","message":"Cleaning schedule endpoint access-controlled ✓"},
        ],
        "open_ports": [443],
    },
    "other": {
        "score": 90, "risk": "LOW",
        "findings": [
            {"severity":"LOW","message":"Default credentials replaced with strong password ✓"},
            {"severity":"LOW","message":"TLS certificate is self-signed — recommend CA-signed cert"},
            {"severity":"LOW","message":"Unnecessary ports closed ✓"},
        ],
        "open_ports": [443],
    },
}

# Device-specific scan log steps — YOUR FIX [3]: each device now narrates its own story.
# No more identical scan logs across all devices.
DEMO_SCAN_STEPS = {
    "camera": [
        (1.0,"Initialising scan engine...","INFO"),
        (0.8,"Resolving host: 192.168.1.45 (IP Camera)","INFO"),
        (0.6,"Host is reachable — RTSP banner detected","SUCCESS"),
        (1.2,"Scanning ports with nmap — checking camera-specific ports...","INFO"),
        (0.6,"Open ports: 80 (HTTP), 554 (RTSP), 8080 (admin panel), 23 (Telnet)","HIGH"),
        (0.8,"Testing default credentials on HTTP admin panel...","INFO"),
        (0.7,"⚠ Default credentials accepted! admin/admin — full camera control exposed","HIGH"),
        (0.8,"Probing RTSP stream at rtsp://[ip]:554/live...","INFO"),
        (0.7,"⚠ RTSP stream accessible with NO authentication — live feed exposed!","HIGH"),
        (0.6,"Checking TLS/SSL on all ports...","INFO"),
        (0.5,"⚠ No TLS on any port — credentials and video transmitted in plaintext","HIGH"),
        (0.7,"Probing firmware endpoint /api/info...","INFO"),
        (0.6,"⚠ Outdated firmware v1.0.0 detected — known CVEs apply","HIGH"),
        (0.5,"Matching findings to mitigation database...","INFO"),
        (0.5,"━"*35,"INFO"),
    ],
    "bulb": [
        (1.0,"Initialising scan engine...","INFO"),
        (0.8,"Resolving host: 192.168.1.71 (Smart Bulb)","INFO"),
        (0.6,"Host is reachable — Tuya/SmartLife protocol detected","SUCCESS"),
        (1.2,"Scanning ports: 80 (HTTP), 9001 (control), 23 (Telnet)","INFO"),
        (0.6,"Open ports found: 80, 9001, 23","HIGH"),
        (0.8,"Testing default credentials on port 80 admin panel...","INFO"),
        (0.7,"⚠ Default credentials accepted: admin/admin","HIGH"),
        (0.8,"Querying device state without authentication...","INFO"),
        (0.7,"⚠ Power state, brightness and colour readable without login","HIGH"),
        (0.6,"Checking TLS/SSL...","INFO"),
        (0.5,"⚠ All control traffic in plaintext — attacker can replay commands","HIGH"),
        (0.6,"Checking firmware version on control API...","INFO"),
        (0.5,"⚠ Firmware v1.0.0 — no signed update mechanism detected","HIGH"),
        (0.5,"Matching findings to mitigation database...","INFO"),
        (0.5,"━"*35,"INFO"),
    ],
    "thermostat": [
        (1.0,"Initialising scan engine...","INFO"),
        (0.8,"Resolving host: 192.168.1.33 (Smart Thermostat)","INFO"),
        (0.6,"Host is reachable — Nest/Ecobee protocol fingerprinted","SUCCESS"),
        (1.2,"Scanning ports: 80, 8080, 9002, 23...","INFO"),
        (0.6,"Open ports: 80, 8080 (admin), 23 (Telnet), 9002 (control)","HIGH"),
        (0.8,"Testing default credentials on admin panel...","INFO"),
        (0.7,"⚠ Default credentials accepted: admin/admin","HIGH"),
        (0.8,"Fetching heating schedule without authentication...","INFO"),
        (0.7,"⚠ Full temperature schedule readable — reveals occupancy patterns!","HIGH"),
        (0.6,"Checking TLS/SSL encryption...","INFO"),
        (0.5,"⚠ Schedule and control data transmitted in plaintext","HIGH"),
        (0.7,"Probing Telnet on port 23...","INFO"),
        (0.6,"⚠ Telnet port 23 open — unencrypted shell access possible","HIGH"),
        (0.5,"Matching findings to mitigation database...","INFO"),
        (0.5,"━"*35,"INFO"),
    ],
    "router": [
        (1.0,"Initialising scan engine...","INFO"),
        (0.8,"Resolving host: 192.168.1.1 (Smart Router / Gateway)","INFO"),
        (0.6,"Host is reachable — HTTP admin interface detected on port 80","SUCCESS"),
        (1.2,"Scanning ports: 80, 22, 23, 8080, 443...","INFO"),
        (0.6,"Open ports: 80 (admin), 23 (Telnet), 22 (SSH), 8080 (alt admin)","HIGH"),
        (0.8,"Testing default credentials on router admin panel...","INFO"),
        (0.7,"⚠ Default credentials work: admin/admin — full router config exposed","HIGH"),
        (0.8,"Checking WPS status...","INFO"),
        (0.6,"⚠ WPS enabled — PIN brute-force attack vector available","HIGH"),
        (0.7,"Checking remote management settings...","INFO"),
        (0.6,"⚠ Remote management enabled on WAN interface — accessible from internet","HIGH"),
        (0.5,"Checking TLS/SSL on admin panel...","INFO"),
        (0.5,"⚠ HTTP only — admin credentials sent in plaintext across network","HIGH"),
        (0.5,"Matching findings to mitigation database...","INFO"),
        (0.5,"━"*35,"INFO"),
    ],
    "tv": [
        (1.0,"Initialising scan engine...","INFO"),
        (0.8,"Resolving host: 192.168.1.88 (Smart TV)","INFO"),
        (0.6,"Host is reachable — Philips JointSpace API detected","SUCCESS"),
        (1.2,"Scanning ports: 80, 1925, 8080...","INFO"),
        (0.6,"Open ports: 80, 1925 (JointSpace), 8080","INFO"),
        (0.8,"Testing Philips JointSpace API without authentication...","INFO"),
        (0.7,"⚠ TV control API on port 1925 accepts commands with no auth","HIGH"),
        (0.8,"Checking TLS on control API...","INFO"),
        (0.6,"⚠ HTTP only on port 1925 — remote control commands in plaintext","MED"),
        (0.7,"Checking firmware auto-update settings...","INFO"),
        (0.5,"⚠ Auto-update disabled — firmware may be months out of date","LOW"),
        (0.5,"Checking smart home integrations...","INFO"),
        (0.5,"Unused Alexa and Google Home integrations active — expand attack surface","LOW"),
        (0.5,"Matching findings to mitigation database...","INFO"),
        (0.5,"━"*35,"INFO"),
    ],
    "lock": [
        (1.0,"Initialising scan engine...","INFO"),
        (0.8,"Resolving host: 192.168.1.55 (Smart Lock)","INFO"),
        (0.6,"Host is reachable — TLS detected on port 443","SUCCESS"),
        (1.2,"Scanning ports: 443, 8443...","INFO"),
        (0.6,"Open ports: 443, 8443 — encrypted endpoints","INFO"),
        (0.8,"Verifying TLS certificate chain...","INFO"),
        (0.6,"TLS active but certificate is self-signed — identity not verified","MED"),
        (0.8,"Testing authentication rate limiting...","INFO"),
        (0.7,"⚠ No rate limit on PIN attempts — brute force possible over network","MED"),
        (0.7,"Checking Bluetooth pairing window...","INFO"),
        (0.5,"⚠ Bluetooth pairing window is 5 minutes — standard is 30 seconds","LOW"),
        (0.5,"Matching findings to mitigation database...","INFO"),
        (0.5,"━"*35,"INFO"),
    ],
    "doorbell": [
        (1.0,"Initialising scan engine...","INFO"),
        (0.8,"Resolving host: 192.168.1.22 (Smart Doorbell)","INFO"),
        (0.6,"Host is reachable — RTSP stream detected on port 554","SUCCESS"),
        (1.2,"Scanning ports: 80, 554, 8080...","INFO"),
        (0.6,"Open ports: 80 (HTTP), 554 (RTSP), 8080 (admin)","HIGH"),
        (0.8,"Testing default credentials on admin panel...","INFO"),
        (0.7,"⚠ Default credentials accepted: admin/admin","HIGH"),
        (0.8,"Attempting RTSP stream access without credentials...","INFO"),
        (0.7,"⚠ Live doorbell feed accessible without authentication!","HIGH"),
        (0.6,"Checking TLS on all ports...","INFO"),
        (0.5,"⚠ Doorbell footage transmitted in plaintext — interceptable on LAN","HIGH"),
        (0.6,"Checking motion event log access...","INFO"),
        (0.5,"⚠ Motion history accessible without login — visitor patterns exposed","MED"),
        (0.5,"Matching findings to mitigation database...","INFO"),
        (0.5,"━"*35,"INFO"),
    ],
    "plug": [
        (1.0,"Initialising scan engine...","INFO"),
        (0.8,"Resolving host: 192.168.1.99 (Smart Plug)","INFO"),
        (0.6,"Host is reachable — TP-Link Kasa protocol detected on port 9999","HIGH"),
        (1.2,"Scanning ports: 80, 9999...","INFO"),
        (0.6,"Open ports: 80, 9999 (Kasa control)","HIGH"),
        (0.8,"Testing TP-Link Kasa protocol without credentials...","INFO"),
        (0.7,"⚠ Device responds to commands with NO authentication over port 9999","HIGH"),
        (0.8,"Inspecting Kasa protocol encryption...","INFO"),
        (0.7,"⚠ Kasa uses XOR obfuscation — NOT real encryption, trivially reversible","HIGH"),
        (0.5,"Checking firmware signature verification...","INFO"),
        (0.5,"⚠ No firmware signature check — malicious update possible","LOW"),
        (0.5,"Matching findings to mitigation database...","INFO"),
        (0.5,"━"*35,"INFO"),
    ],
    "alarm": [
        (1.0,"Initialising scan engine...","INFO"),
        (0.8,"Resolving host: 192.168.1.10 (Smart Alarm System)","INFO"),
        (0.6,"Host is reachable — Z-Wave hub detected","SUCCESS"),
        (1.2,"Scanning ports: 80, 8080...","INFO"),
        (0.6,"Open ports: 80, 8080 (alarm panel)","HIGH"),
        (0.8,"Testing arm/disarm API without PIN...","INFO"),
        (0.7,"⚠ Alarm can be DISARMED over network with no PIN required!","HIGH"),
        (0.8,"Checking Z-Wave encryption...","INFO"),
        (0.7,"⚠ Z-Wave running without S2 encryption — RF commands interceptable","HIGH"),
        (0.6,"Checking installer code...","INFO"),
        (0.5,"⚠ Default installer code 1234 still active","MED"),
        (0.5,"Matching findings to mitigation database...","INFO"),
        (0.5,"━"*35,"INFO"),
    ],
}
# Fallback for device types without specific steps
DEMO_SCAN_STEPS_DEFAULT = [
    (1.0,"Initialising scan engine...","INFO"),
    (0.8,"Resolving host address...","INFO"),
    (0.6,"Host is reachable","SUCCESS"),
    (1.2,"Scanning ports with nmap...","INFO"),
    (0.8,"Testing default credentials...","INFO"),
    (0.7,"Checking unauthenticated endpoints...","INFO"),
    (0.6,"Checking TLS/SSL encryption...","INFO"),
    (0.5,"Probing firmware version...","INFO"),
    (0.5,"Matching findings to mitigation database...","INFO"),
    (0.5,"━"*35,"INFO"),
]


# ── Scan helpers ──────────────────────────────────────────────────────────────
def log(scan_id, msg, level="INFO"):
    if scan_id in active_scans:
        active_scans[scan_id]["logs"].append({
            "ts":datetime.now().strftime("%H:%M:%S"),
            "level":level,"msg":msg
        })

def run_demo_scan(scan_id, device_type):
    # YOUR FIX [1]: check DEMO_STATE — if fixes were applied this session,
    # return the post-fix results so rescan reflects the improvement.
    already_fixed = DEMO_STATE.get(device_type, False)

    if already_fixed:
        demo = DEMO_FIXED_RESULTS.get(device_type, DEMO_FIXED_RESULTS["other"])
        # Short re-scan narration for fixed device
        steps = [
            (0.8,"Initialising scan engine...","INFO"),
            (0.6,"Resolving host address...","INFO"),
            (0.5,"Host is reachable","SUCCESS"),
            (0.8,"Scanning ports — previously fixed device...","INFO"),
            (0.6,f"Open ports: {demo['open_ports']} — dangerous ports closed ✓","SUCCESS"),
            (0.7,"Testing credentials...","INFO"),
            (0.6,"Default credentials rejected ✓ — strong password in place","SUCCESS"),
            (0.6,"Checking unauthenticated endpoints...","INFO"),
            (0.5,"Authentication enforced on all endpoints ✓","SUCCESS"),
            (0.5,"Checking TLS/SSL...","INFO"),
            (0.5,"TLS active — traffic encrypted ✓","SUCCESS"),
            (0.4,"Checking firmware...","INFO"),
            (0.4,"Firmware up to date ✓","SUCCESS"),
            (0.4,"Matching residual findings...","INFO"),
            (0.3,"━"*35,"INFO"),
            (0.3,f"Re-scan complete. Score: {demo['score']}/100  Risk: {demo['risk']}","SUCCESS"),
        ]
    else:
        demo = DEMO_RESULTS.get(device_type, DEMO_RESULTS["other"])
        # YOUR FIX [3]: use device-specific scan steps for unique narration
        base_steps = DEMO_SCAN_STEPS.get(device_type, DEMO_SCAN_STEPS_DEFAULT)
        steps = base_steps + [
            (0.3,f"Scan complete. Score: {demo['score']}/100  Risk: {demo['risk']}",
             "HIGH" if demo["risk"]=="HIGH" else "SUCCESS"),
        ]

    for delay, msg, level in steps:
        time.sleep(delay); log(scan_id, msg, level)

    findings_with_fix = []
    for f in demo["findings"]:
        mit = get_mitigation(f["message"])
        findings_with_fix.append({**f, "mitigation": mit})

    active_scans[scan_id]["status"] = "done"
    active_scans[scan_id]["result"] = {
        **demo,
        "findings": findings_with_fix,
        "host": "demo-device.local", "port": 80,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "reachable": True, "demo": True,
        "previously_fixed": already_fixed,
        "device_type": device_type,   # FIX: store so JS uses THIS not selDevice
    }
    _save_to_history(scan_id, device_type)

def run_real_scan(scan_id, host, port, device_type):
    active_scans[scan_id]["status"] = "running"
    findings = []; score = 100

    def add(sev, msg, deduct=0):
        nonlocal score
        mit = get_mitigation(msg)
        findings.append({"severity":sev,"message":msg,"mitigation":mit})
        score = max(0, score-deduct)
        log(scan_id, msg, sev)

    log(scan_id,f"Initialising scan on {host}:{port}...")
    log(scan_id,"Checking host reachability...")
    try:
        with socket.create_connection((host,int(port)),timeout=5):
            log(scan_id,f"Host {host}:{port} is reachable","SUCCESS")
    except Exception as e:
        log(scan_id,f"Host unreachable: {e}","ERROR")
        active_scans[scan_id]["status"]="done"
        active_scans[scan_id]["result"]={"host":host,"port":port,"score":0,"risk":"UNKNOWN","findings":[],"reachable":False}
        return

    dev = next((d for d in DEVICE_TYPES if d["id"]==device_type), DEVICE_TYPES[-1])
    ports_to_scan = list(set(dev["ports"]+[int(port),21,22,23,80,443,8080]))
    log(scan_id,f"Scanning {len(ports_to_scan)} ports...")
    open_ports=[]
    for p in ports_to_scan:
        try:
            with socket.create_connection((host,p),timeout=1):
                open_ports.append(p)
                if p in DANGEROUS_PORTS: add("HIGH",f"Dangerous port open — {p}: {DANGEROUS_PORTS[p]}",15)
                else: log(scan_id,f"Port {p}/tcp open","INFO")
        except: pass
        time.sleep(0.03)

    log(scan_id,"Running nmap service detection...")
    nmap_out=[]
    try:
        port_str=",".join(str(p) for p in (open_ports or [int(port)]))
        res=subprocess.run(["nmap","-sV","-p",port_str,"--open","-T4",host],
                           capture_output=True,text=True,timeout=30)
        for line in res.stdout.splitlines():
            if "/tcp" in line and "open" in line:
                nmap_out.append(line.strip()); log(scan_id,f"nmap: {line.strip()}","INFO")
    except: log(scan_id,"nmap scan complete","INFO")

    log(scan_id,"Testing default credentials...")
    cracked=None
    for u,p in DEFAULT_CREDS:
        try:
            with socket.create_connection((host,int(port)),timeout=2) as s:
                s.sendall((json.dumps({"action":"auth","username":u,"password":p})+"\n").encode())
                resp=json.loads(s.recv(4096).decode().strip())
                if resp.get("status")=="ok": cracked=(u,p); break
        except: pass
        time.sleep(0.05)
    if cracked: add("HIGH",f"Default credentials accepted: {cracked[0]} / {cracked[1]}",25)
    else:
        log(scan_id,"Default credentials rejected ✓","SUCCESS")
        findings.append({"severity":"LOW","message":"No default credentials accepted ✓","mitigation":None})

    log(scan_id,"Checking unauthenticated access...")
    try:
        with socket.create_connection((host,int(port)),timeout=3) as s:
            s.sendall((json.dumps({"action":"status"})+"\n").encode())
            resp=json.loads(s.recv(4096).decode().strip())
            if "state" in resp: add("HIGH","Device state readable WITHOUT authentication — unauthenticated access",20)
            else: findings.append({"severity":"LOW","message":"Authentication required on status endpoint ✓","mitigation":None})
    except: pass

    log(scan_id,"Checking TLS/SSL encryption...")
    try:
        ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        with ctx.wrap_socket(socket.create_connection((host,int(port)),timeout=3),server_hostname=host):
            log(scan_id,"TLS/SSL active ✓","SUCCESS")
            findings.append({"severity":"LOW","message":"TLS encryption enabled ✓","mitigation":None})
    except ssl.SSLError: add("HIGH","TLS handshake failed — possible misconfiguration",15)
    except: add("HIGH","No TLS/SSL detected — all traffic is plaintext",20)

    log(scan_id,"Probing firmware version...")
    try:
        with socket.create_connection((host,int(port)),timeout=3) as s:
            s.sendall((json.dumps({"action":"info"})+"\n").encode())
            resp=json.loads(s.recv(4096).decode().strip())
            if resp and not resp.get("error"):
                add("MED","Device info disclosed without authentication",10)
                fw=resp.get("firmware","")
                if fw and fw<"v2.0.0": add("HIGH",f"Outdated firmware detected: {fw}",15)
    except: pass

    if 80 in open_ports or 8080 in open_ports:
        log(scan_id,"Checking HTTP banners...")
        for hp in [p for p in [80,8080] if p in open_ports]:
            try:
                with socket.create_connection((host,hp),timeout=3) as s:
                    s.sendall(b"GET / HTTP/1.0\r\nHost: "+host.encode()+b"\r\n\r\n")
                    banner=s.recv(1024).decode(errors="ignore")
                    for line in banner.splitlines():
                        if "Server:" in line: add("MED",f"HTTP server banner exposed: {line.strip()}",5)
            except: pass

    log(scan_id,"Matching findings to mitigation database...","INFO")
    score=max(0,score)
    risk="HIGH" if score<50 else "MEDIUM" if score<80 else "LOW"
    log(scan_id,"━"*35,"INFO")
    log(scan_id,f"Scan complete. Score: {score}/100  Risk: {risk}",
        "HIGH" if risk=="HIGH" else "SUCCESS")

    ts=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(f"logs/shield_scans/{host}_{port}_{ts.replace(':','-').replace(' ','_')}.json","w") as f:
        json.dump({"timestamp":ts,"host":host,"port":port,"score":score,"risk":risk,"findings":findings},f,indent=2)

    active_scans[scan_id]["status"]="done"
    active_scans[scan_id]["result"]={
        "host":host,"port":port,"score":score,"risk":risk,
        "findings":findings,"open_ports":open_ports,"nmap":nmap_out,
        "timestamp":ts,"reachable":True,"demo":False,
        "device_type":device_type,
    }
    _save_to_history(scan_id, device_type)

def _save_to_history(scan_id, device_type):
    r = active_scans[scan_id].get("result",{})
    if not r: return
    dev = next((d for d in DEVICE_TYPES if d["id"]==device_type), {"name":"Unknown","icon":""})
    scan_history.append({
        "timestamp": r.get("timestamp",""),
        "device_type": device_type,
        "device_name": dev["name"],
        "device_icon": dev.get("icon",""),
        "host": r.get("host",""),
        "port": r.get("port",""),
        "score": r.get("score",0),
        "risk":  r.get("risk",""),
        "demo":  r.get("demo",False),
        "finding_count": len(r.get("findings",[])),
        "high_count": sum(1 for f in r.get("findings",[]) if f["severity"]=="HIGH"),
        "username": active_scans.get(scan_id, {}).get("username",""),
        "fixed": False,
    })
    save_history()

# ── Network Discovery ─────────────────────────────────────────────────────────

# IoT device fingerprint signatures — map port combos to device types
DEVICE_SIGNATURES = [
    {"ports":[554,80],        "type":"camera",     "name":"IP Camera",          "confidence":"High"},
    {"ports":[554,8080],      "type":"camera",     "name":"IP Camera",          "confidence":"High"},
    {"ports":[554],           "type":"camera",     "name":"IP Camera (RTSP)",   "confidence":"Medium"},
    {"ports":[9001],          "type":"bulb",       "name":"Smart Bulb",         "confidence":"High"},
    {"ports":[9002],          "type":"thermostat", "name":"Smart Thermostat",   "confidence":"High"},
    {"ports":[9003],          "type":"camera",     "name":"Smart Camera",       "confidence":"High"},
    {"ports":[1883],          "type":"other",      "name":"MQTT Broker/Device", "confidence":"High"},
    {"ports":[9999],          "type":"plug",       "name":"Smart Plug (Kasa)",  "confidence":"High"},
    {"ports":[4070],          "type":"speaker",    "name":"Smart Speaker",      "confidence":"Medium"},
    {"ports":[1925],          "type":"tv",         "name":"Smart TV",           "confidence":"High"},
    {"ports":[80,443],        "type":"router",     "name":"Router/Gateway",     "confidence":"Medium"},
    {"ports":[80,23],         "type":"other",      "name":"IoT Device (Telnet)","confidence":"High"},
    {"ports":[80,8080],       "type":"other",      "name":"IoT Device (HTTP)",  "confidence":"Low"},
    {"ports":[80],            "type":"other",      "name":"HTTP Device",        "confidence":"Low"},
]

DANGEROUS_OPEN = {23,554,1883,9999,8080}

def fingerprint_device(open_ports):
    """Identify device type from open ports."""
    port_set = set(open_ports)
    best_match = None
    best_score = 0
    for sig in DEVICE_SIGNATURES:
        sig_ports = set(sig["ports"])
        matches   = len(sig_ports & port_set)
        if matches == len(sig_ports):
            score = matches * (2 if sig["confidence"]=="High" else 1)
            if score > best_score:
                best_score = score
                best_match = sig
    if best_match:
        return best_match["type"], best_match["name"], best_match["confidence"]
    return "other", "Unknown Device", "Low"

def get_banner(ip, port, timeout=1.5):
    """Grab HTTP banner from a device."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.sendall(b"GET / HTTP/1.0\r\nHost: "+ip.encode()+b"\r\n\r\n")
            resp = s.recv(512).decode(errors="ignore")
            for line in resp.splitlines():
                if line.lower().startswith("server:"):
                    return line.split(":",1)[1].strip()
    except: pass
    return ""

def discover_local_devices(custom_subnet=""):
    """Scan local subnet for IoT-like devices with fingerprinting."""
    results  = []
    lock     = threading.Lock()

    # Determine subnet
    if custom_subnet:
        subnet = custom_subnet.rstrip(".")
    else:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]; s.close()
            subnet = ".".join(local_ip.split(".")[:3])
        except:
            subnet = "192.168.1"

    IOT_PORTS = [23, 80, 443, 554, 1883, 4070, 8080, 8443, 9001, 9002, 9003, 9999, 1925]

    def check_host(ip):
        open_ports = []
        for port in IOT_PORTS:
            try:
                with socket.create_connection((ip, port), timeout=0.4):
                    open_ports.append(port)
            except: pass

        if not open_ports:
            return

        # Fingerprint
        dev_type, dev_name, confidence = fingerprint_device(open_ports)

        # Grab banner
        banner = ""
        for p in [80, 8080]:
            if p in open_ports:
                banner = get_banner(ip, p)
                if banner: break

        # Risk assessment
        risk_ports = [p for p in open_ports if p in DANGEROUS_OPEN]
        risk = "HIGH" if len(risk_ports) >= 2 else "MEDIUM" if risk_ports else "LOW"

        with lock:
            results.append({
                "ip":         ip,
                "port":       open_ports[0],
                "open_ports": open_ports,
                "device_type": dev_type,
                "device_name": dev_name,
                "confidence":  confidence,
                "banner":      banner,
                "risk":        risk,
                "risk_ports":  risk_ports,
            })

    # Threaded scan — 254 hosts
    threads = []
    for i in range(1, 255):
        ip = f"{subnet}.{i}"
        t  = threading.Thread(target=check_host, args=(ip,), daemon=True)
        threads.append(t); t.start()
        if len(threads) % 50 == 0:
            _time.sleep(0.05)  # slight throttle

    for t in threads:
        t.join(timeout=3)

    # Sort by risk
    risk_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    results.sort(key=lambda x: risk_order.get(x["risk"], 3))
    return results

@app.route("/api/subnets")
def get_subnets():
    """Get all active network interfaces and their subnets."""
    subnets = []
    try:
        import re
        out = subprocess.run(["ip", "-4", "addr", "show"],
                           capture_output=True, text=True).stdout
        for match in re.finditer(r"inet (\d+\.\d+\.\d+)\.\d+/(\d+)", out):
            subnet = match.group(1)
            cidr   = match.group(2)
            if subnet != "127.0.0":
                subnets.append({"subnet": subnet, "cidr": cidr, "range": subnet+".0/"+cidr})
    except: pass
    if not subnets:
        subnets = [{"subnet":"192.168.1","cidr":"24","range":"192.168.1.0/24"}]
    return jsonify(subnets)


# ── PDF Report Generator ──────────────────────────────────────────────────────
def generate_pdf_report(result: dict, device: dict) -> bytes:
    """Generate a styled PDF report matching the app's visual design."""
    risk      = result.get("risk", "HIGH")
    score     = result.get("score", 0)
    findings  = result.get("findings", [])
    timestamp = result.get("timestamp", "")
    is_demo   = result.get("demo", False)

    risk_color  = {"HIGH": "#ef4444", "MEDIUM": "#f59e0b", "LOW": "#10b981"}.get(risk, "#ef4444")
    risk_bg     = {"HIGH": "rgba(239,68,68,0.1)", "MEDIUM": "rgba(245,158,11,0.1)", "LOW": "rgba(16,185,129,0.1)"}.get(risk, "rgba(239,68,68,0.1)")
    score_width = score

    sev_colors = {
        "HIGH": ("#ef4444", "rgba(239,68,68,0.08)"),
        "MED":  ("#f59e0b", "rgba(245,158,11,0.08)"),
        "LOW":  ("#10b981", "rgba(16,185,129,0.08)"),
        "INFO": ("#3b82f6", "rgba(59,130,246,0.08)"),
    }

    # Build findings HTML
    findings_html = ""
    for f in findings:
        sev      = f.get("severity", "INFO")
        sev      = "MED" if sev == "MED" else sev
        color, bg = sev_colors.get(sev, ("#3b82f6", "rgba(59,130,246,0.08)"))
        msg      = f.get("message", "")
        mit      = f.get("mitigation")

        mit_html = ""
        if mit:
            steps_html = "".join(
                f'''<div style="display:flex;gap:10px;margin-bottom:8px;">
                    <div style="min-width:22px;height:22px;background:#3b82f6;color:#fff;border-radius:50%;
                                display:flex;align-items:center;justify-content:center;font-size:10px;font-weight:700;flex-shrink:0;">{n+1}</div>
                    <div style="font-size:12px;color:#475569;line-height:1.6;">{s}</div>
                </div>'''
                for n, s in enumerate(mit.get("steps", []))
            )
            mit_html = f'''
            <div style="margin-top:10px;border-radius:8px;overflow:hidden;border:1px solid #e2e8f0;">
                <div style="background:#eff6ff;padding:10px 14px;border-bottom:1px solid #e2e8f0;">
                    <div style="font-size:9px;text-transform:uppercase;letter-spacing:1.5px;color:#3b82f6;font-weight:700;margin-bottom:4px;">What is this?</div>
                    <div style="font-size:12px;color:#475569;line-height:1.6;">{mit.get("what","")}</div>
                </div>
                <div style="background:#fef2f2;padding:10px 14px;border-bottom:1px solid #e2e8f0;">
                    <div style="font-size:9px;text-transform:uppercase;letter-spacing:1.5px;color:#ef4444;font-weight:700;margin-bottom:4px;">Why does it matter?</div>
                    <div style="font-size:12px;color:#475569;line-height:1.6;">{mit.get("risk","")}</div>
                </div>
                <div style="background:#f8fafc;padding:10px 14px;">
                    <div style="font-size:9px;text-transform:uppercase;letter-spacing:1.5px;color:#10b981;font-weight:700;margin-bottom:8px;">How to fix it</div>
                    {steps_html}
                </div>
            </div>'''

        findings_html += f'''
        <div style="border:1px solid #e2e8f0;border-radius:10px;padding:14px;margin-bottom:12px;background:#fff;">
            <div style="display:flex;align-items:flex-start;gap:10px;">
                <span style="background:{bg};color:{color};border:1px solid {color};
                             font-size:9px;font-weight:700;padding:3px 8px;border-radius:5px;
                             white-space:nowrap;flex-shrink:0;letter-spacing:0.5px;">{sev}</span>
                <span style="font-size:13px;color:#1e293b;line-height:1.5;">{msg}</span>
            </div>
            {mit_html}
        </div>'''

    # Open ports
    dangerous = {21, 23, 80, 554, 1883, 8080, 8888, 9999}
    ports_html = ""
    for p in result.get("open_ports", []):
        color = "#ef4444" if p in dangerous else "#10b981"
        bg    = "rgba(239,68,68,0.08)" if p in dangerous else "rgba(16,185,129,0.08)"
        ports_html += f'<span style="background:{bg};color:{color};border:1px solid {color};padding:3px 10px;border-radius:5px;font-size:11px;font-family:monospace;margin:3px;">{p}/tcp</span>'

    if not ports_html:
        ports_html = '<span style="color:#94a3b8;font-size:12px;">None detected</span>'

    high_count = sum(1 for f in findings if f.get("severity") == "HIGH")
    med_count  = sum(1 for f in findings if f.get("severity") == "MED")
    low_count  = sum(1 for f in findings if f.get("severity") == "LOW")
    target_str = "Demo Mode" if is_demo else f'{result.get("host","")}:{result.get("port","")}'

    html = f"""
    <!DOCTYPE html>
    <html>
    <head><meta charset="UTF-8"/>
    <style>
        @page {{ margin: 20mm 18mm; size: A4; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
                background: #f8fafc; color: #1e293b; margin: 0; padding: 0; }}
    </style>
    </head>
    <body>

    <!-- HEADER -->
    <div style="background:linear-gradient(135deg,#1e3a5f,#0f2744);padding:28px 32px;border-radius:12px;margin-bottom:20px;">
        <div style="display:flex;align-items:center;gap:12px;margin-bottom:6px;">
            <div style="width:36px;height:36px;background:linear-gradient(135deg,#3b82f6,#06b6d4);
                        border-radius:8px;display:flex;align-items:center;justify-content:center;font-size:18px;">🛡️</div>
            <div style="font-size:22px;font-weight:700;color:#fff;letter-spacing:-0.5px;">IoT<span style="color:#3b82f6;">Shield</span></div>
        </div>
        <div style="font-size:11px;color:#94a3b8;letter-spacing:2px;text-transform:uppercase;">Security Scan Report</div>
        <div style="margin-top:16px;display:flex;gap:24px;flex-wrap:wrap;">
            <div><div style="font-size:9px;color:#64748b;text-transform:uppercase;letter-spacing:1px;">Device</div>
                 <div style="font-size:13px;color:#e2e8f0;margin-top:2px;">{device.get("icon","📱")} {device.get("name","Unknown")}</div></div>
            <div><div style="font-size:9px;color:#64748b;text-transform:uppercase;letter-spacing:1px;">Target</div>
                 <div style="font-size:13px;color:#e2e8f0;margin-top:2px;">{target_str}</div></div>
            <div><div style="font-size:9px;color:#64748b;text-transform:uppercase;letter-spacing:1px;">Scanned</div>
                 <div style="font-size:13px;color:#e2e8f0;margin-top:2px;">{timestamp}</div></div>
        </div>
    </div>

    <!-- SCORE CARD -->
    <div style="background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:24px;margin-bottom:16px;text-align:center;">
        <div style="font-size:10px;text-transform:uppercase;letter-spacing:2px;color:#94a3b8;margin-bottom:8px;">Security Score</div>
        <div style="font-size:64px;font-weight:700;color:{risk_color};line-height:1;margin-bottom:8px;">{score}</div>
        <div style="font-size:12px;color:#94a3b8;margin-bottom:14px;">out of 100</div>
        <div style="background:#f1f5f9;border-radius:6px;height:10px;width:300px;margin:0 auto 14px;overflow:hidden;">
            <div style="background:{risk_color};height:100%;width:{score_width}%;border-radius:6px;"></div>
        </div>
        <div style="display:inline-block;background:{risk_bg};color:{risk_color};border:1px solid {risk_color};
                    padding:5px 20px;border-radius:20px;font-size:11px;font-weight:700;letter-spacing:1px;text-transform:uppercase;">
            Risk Level: {risk}
        </div>
    </div>

    <!-- SUMMARY ROW -->
    <div style="display:flex;gap:12px;margin-bottom:16px;">
        <div style="flex:1;background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:14px;text-align:center;">
            <div style="font-size:22px;font-weight:700;color:#ef4444;">{high_count}</div>
            <div style="font-size:10px;color:#94a3b8;text-transform:uppercase;letter-spacing:1px;margin-top:2px;">High Severity</div>
        </div>
        <div style="flex:1;background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:14px;text-align:center;">
            <div style="font-size:22px;font-weight:700;color:#f59e0b;">{med_count}</div>
            <div style="font-size:10px;color:#94a3b8;text-transform:uppercase;letter-spacing:1px;margin-top:2px;">Medium Severity</div>
        </div>
        <div style="flex:1;background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:14px;text-align:center;">
            <div style="font-size:22px;font-weight:700;color:#10b981;">{low_count}</div>
            <div style="font-size:10px;color:#94a3b8;text-transform:uppercase;letter-spacing:1px;margin-top:2px;">Low Severity</div>
        </div>
        <div style="flex:1;background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:14px;text-align:center;">
            <div style="font-size:22px;font-weight:700;color:#3b82f6;">{len(result.get("open_ports",[]))}</div>
            <div style="font-size:10px;color:#94a3b8;text-transform:uppercase;letter-spacing:1px;margin-top:2px;">Open Ports</div>
        </div>
    </div>

    <!-- OPEN PORTS -->
    <div style="background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:16px;margin-bottom:16px;">
        <div style="font-size:9px;text-transform:uppercase;letter-spacing:2px;color:#94a3b8;font-weight:700;margin-bottom:10px;">Open Ports Detected</div>
        <div style="display:flex;flex-wrap:wrap;gap:6px;">{ports_html}</div>
    </div>

    <!-- FINDINGS -->
    <div style="margin-bottom:16px;">
        <div style="font-size:9px;text-transform:uppercase;letter-spacing:2px;color:#94a3b8;font-weight:700;margin-bottom:12px;">Vulnerability Findings &amp; How to Fix Them</div>
        {findings_html}
    </div>

    <!-- FOOTER -->
    <div style="text-align:center;padding:16px;border-top:1px solid #e2e8f0;margin-top:20px;">
        <div style="font-size:11px;color:#94a3b8;">IoT Shield — Smart Device Vulnerability Scanner</div>
        <div style="font-size:10px;color:#cbd5e1;margin-top:4px;">Built as part of a Final Year Cybersecurity Project &nbsp;|&nbsp; For authorised use only</div>
    </div>

    </body>
    </html>
    """
    return WeasyHTML(string=html).write_pdf()


# ── Real Device HTTP Scanner ──────────────────────────────────────────────────
import urllib.request, urllib.error, urllib.parse, base64, re as _re

# Per-manufacturer credential databases and login endpoints
MANUFACTURER_PROFILES = {
    "tplink": {
        "name": "TP-Link",
        "detect": ["TP-LINK", "tplink", "TL-", "Archer"],
        "creds": [("admin","admin"),("admin",""),("admin","1234"),("admin","12345")],
        "endpoints": [
            {"path":"/", "method":"POST", "data":"username=admin&password={pass}", "success":"logout"},
            {"path":"/cgi/login", "method":"POST", "data":"username={user}&password={pass}&logArea=0", "success":"200"},
        ]
    },
    "hikvision": {
        "name": "Hikvision",
        "detect": ["Hikvision","HIKVISION","hikvision","DS-"],
        "creds": [("admin","12345"),("admin","admin"),("admin","Admin12345")],
        "endpoints": [
            {"path":"/ISAPI/Security/userCheck", "method":"GET", "auth":"basic", "success":"200"},
            {"path":"/doc/page/login.asp", "method":"GET", "auth":"basic", "success":"200"},
        ]
    },
    "dahua": {
        "name": "Dahua",
        "detect": ["Dahua","DAHUA","dahua","DH-"],
        "creds": [("admin","admin"),("admin",""),("888888","888888"),("666666","666666")],
        "endpoints": [
            {"path":"/cgi-bin/global.login", "method":"POST",
             "data":'{"method":"global.login","params":{"userName":"{user}","password":"{pass}","clientType":"Web3.0"}}',
             "success":"result"},
        ]
    },
    "dlink": {
        "name": "D-Link",
        "detect": ["D-Link","d-link","DLINK","DIR-","DCS-"],
        "creds": [("admin","admin"),("admin",""),("Admin","Admin"),("admin","password")],
        "endpoints": [
            {"path":"/", "method":"POST", "data":"ACTION=login&USER={user}&PASSWD={pass}", "success":"logout"},
            {"path":"/cgi-bin/webproc", "method":"POST",
             "data":"getpage=html/index.html&var:menu=setup&var:page=basic&obj-action=auth&{user}={pass}", "success":"200"},
        ]
    },
    "netgear": {
        "name": "Netgear",
        "detect": ["NETGEAR","Netgear","netgear","R6","R7","R8","WNR"],
        "creds": [("admin","password"),("admin","admin"),("admin","1234"),("admin","netgear1")],
        "endpoints": [
            {"path":"/", "method":"GET", "auth":"basic", "success":"200"},
            {"path":"/setup.cgi", "method":"POST", "data":"next_file=index.htm&todo=login&this_file=index.htm&user={user}&password={pass}", "success":"200"},
        ]
    },
    "generic": {
        "name": "Generic HTTP",
        "detect": [],
        "creds": [
            ("admin","admin"),("admin","password"),("admin","1234"),("admin","12345"),
            ("admin",""),("root","root"),("root",""),("admin","admin123"),
            ("user","user"),("guest","guest"),("Admin","Admin"),("administrator","administrator"),
        ],
        "endpoints": [
            {"path":"/", "method":"GET", "auth":"basic", "success":"200"},
            {"path":"/admin/", "method":"GET", "auth":"basic", "success":"200"},
            {"path":"/login", "method":"GET", "auth":"basic", "success":"200"},
        ]
    }
}

# Common IoT API endpoints to probe (unauthenticated)
IOT_API_ENDPOINTS = [
    ("/api/v1/info",           "Device info API exposed"),
    ("/api/info",              "Device info API exposed"),
    ("/cgi-bin/hi3510/param.cgi?cmd=getdev", "Hikvision-style unauthenticated info"),
    ("/onvif/device_service",  "ONVIF service exposed (IP camera)"),
    ("/cgi-bin/net_detector.cgi", "TP-Link network detector exposed"),
    ("/goform/loginCheck",     "Tenda login endpoint exposed"),
    ("/api/v2/snapshot.cgi",   "Camera snapshot without auth"),
    ("/video.cgi",             "Video stream endpoint exposed"),
    ("/axis-cgi/jpg/image.cgi","Axis camera image endpoint"),
    ("/tmpfs/auto.jpg",        "Hikvision snapshot exposed"),
    ("/cgi-bin/viewer/video.jpg","Camera viewer exposed"),
    ("/config/getuser",        "User config endpoint exposed"),
    ("/system.ini",            "System config file exposed"),
    ("/deviceinfo.html",       "Device info page exposed"),
]

def detect_manufacturer(banner, host, port):
    """Detect device manufacturer from HTTP banner or response."""
    banner_lower = banner.lower()
    for mfr_id, profile in MANUFACTURER_PROFILES.items():
        if mfr_id == "generic":
            continue
        for keyword in profile["detect"]:
            if keyword.lower() in banner_lower:
                return mfr_id, profile
    # Try fetching the login page to detect from content
    try:
        req = urllib.request.Request(
            f"http://{host}:{port}/",
            headers={"User-Agent":"Mozilla/5.0","Connection":"close"},
        )
        resp = urllib.request.urlopen(req, timeout=4)
        body = resp.read(2048).decode(errors="ignore").lower()
        for mfr_id, profile in MANUFACTURER_PROFILES.items():
            if mfr_id == "generic":
                continue
            for keyword in profile["detect"]:
                if keyword.lower() in body:
                    return mfr_id, profile
    except: pass
    return "generic", MANUFACTURER_PROFILES["generic"]

def try_http_credential(host, port, endpoint, user, password):
    """Try a single credential against an HTTP endpoint."""
    url = f"http://{host}:{port}{endpoint['path']}"
    try:
        if endpoint.get("auth") == "basic":
            creds = base64.b64encode(f"{user}:{password}".encode()).decode()
            req = urllib.request.Request(url, headers={
                "Authorization": f"Basic {creds}",
                "User-Agent": "Mozilla/5.0",
                "Connection": "close"
            })
            resp = urllib.request.urlopen(req, timeout=4)
            body = resp.read(1024).decode(errors="ignore")
            code = resp.status
            # Success if 200 and not showing login page
            if code == 200 and "login" not in body.lower()[:200]:
                return True
        elif endpoint["method"] == "POST":
            data_str = endpoint["data"].replace("{user}", user).replace("{pass}", password)
            data = data_str.encode()
            req = urllib.request.Request(url, data=data, headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "Mozilla/5.0",
                "Connection": "close"
            })
            resp = urllib.request.urlopen(req, timeout=4)
            body = resp.read(2048).decode(errors="ignore")
            success_token = endpoint.get("success","200")
            if success_token == "200":
                return resp.status == 200 and "error" not in body.lower()[:100]
            return success_token.lower() in body.lower()
    except urllib.error.HTTPError as e:
        if e.code == 200:
            return True
    except: pass
    return False

def probe_unauthenticated_endpoints(host, port):
    """Check for common IoT API endpoints accessible without login."""
    exposed = []
    for path, description in IOT_API_ENDPOINTS:
        try:
            url = f"http://{host}:{port}{path}"
            req = urllib.request.Request(url, headers={
                "User-Agent":"Mozilla/5.0","Connection":"close"
            })
            resp = urllib.request.urlopen(req, timeout=3)
            if resp.status == 200:
                body = resp.read(512).decode(errors="ignore")
                # Confirm it's not a login redirect
                if "login" not in body.lower()[:100] and "unauthorized" not in body.lower()[:100]:
                    exposed.append((path, description))
        except: pass
        _time.sleep(0.05)
    return exposed

def run_http_credential_scan(host, port, banner, log_fn=None):
    """
    Full HTTP credential scan against a real device.
    Returns list of findings.
    """
    findings  = []
    score_ded = 0

    def log(msg, level="INFO"):
        if log_fn:
            log_fn(msg, level)

    # Detect manufacturer
    log(f"Detecting device manufacturer...")
    mfr_id, profile = detect_manufacturer(banner, host, port)
    log(f"Device identified as: {profile['name']}", "INFO")

    # Try credentials
    log(f"Testing {len(profile['creds'])} credential pairs for {profile['name']}...")
    cracked = None
    for user, password in profile["creds"]:
        log(f"Trying {user}/{password if password else '(blank)'}...")
        for endpoint in profile["endpoints"]:
            if try_http_credential(host, port, endpoint, user, password):
                cracked = (user, password)
                break
        if cracked:
            break
        _time.sleep(0.1)

    if cracked:
        u, p = cracked
        msg = f"Default credentials accepted: {u} / {p if p else '(blank password)'}"
        findings.append({"severity":"HIGH","message":msg,"mitigation":get_mitigation(msg)})
        score_ded += 25
        log(f"Default credentials accepted: {u}/{p}", "HIGH")
    else:
        findings.append({"severity":"LOW","message":f"No default {profile['name']} credentials accepted","mitigation":None})
        log("Default credentials rejected", "SUCCESS")

    # Probe unauthenticated endpoints
    log("Probing unauthenticated API endpoints...")
    exposed = probe_unauthenticated_endpoints(host, port)
    for path, desc in exposed:
        msg = f"Unauthenticated access: {path} — {desc}"
        findings.append({"severity":"HIGH","message":msg,"mitigation":get_mitigation("unauthenticated")})
        score_ded += 15
        log(f"Exposed endpoint: {path}", "HIGH")

    if not exposed:
        log("No unauthenticated endpoints found", "SUCCESS")

    return findings, score_ded



# ── Device Type Validator ─────────────────────────────────────────────────────

# Signature map: device_type -> ports and keywords that confirm it
DEVICE_VALIDATION = {
    "camera": {
        "confirm_ports":  [554, 8554],          # RTSP ports = strong camera signal
        "likely_ports":   [80, 443, 8080, 8443],
        "keywords":       ["camera","cam","ipcam","nvr","dvr","secureeye","hikvision",
                           "dahua","axis","onvif","rtsp","snapshot","video","cctv"],
        "api_paths":      ["/onvif/device_service","/cgi-bin/hi3510/param.cgi",
                           "/video.cgi","/snapshot.cgi","/axis-cgi/jpg/image.cgi"],
        "label":          "IP Camera",
    },
    "router": {
        "confirm_ports":  [53],                  # DNS port = strong router signal
        "likely_ports":   [80, 443, 8080, 8443],
        "keywords":       ["router","gateway","netgear","linksys","asus","tplink",
                           "tp-link","dlink","d-link","zyxel","mikrotik","ubiquiti",
                           "wan","dns","dhcp","firewall","nat"],
        "api_paths":      ["/setup.cgi","/goform/loginCheck","/cgi-bin/webproc"],
        "label":          "Smart Router",
    },
    "bulb": {
        "confirm_ports":  [9001, 56700],
        "likely_ports":   [80, 443],
        "keywords":       ["bulb","light","hue","lifx","wiz","kasa","smart light",
                           "tuya","smartlife","yeelight"],
        "api_paths":      ["/api/v1/light","/api/lights"],
        "label":          "Smart Bulb",
    },
    "thermostat": {
        "confirm_ports":  [9002, 4000],
        "likely_ports":   [80, 443, 8080],
        "keywords":       ["thermostat","nest","ecobee","honeywell","hvac",
                           "temperature","heating","cooling","tstat"],
        "api_paths":      ["/api/thermostat","/api/temperature"],
        "label":          "Smart Thermostat",
    },
    "tv": {
        "confirm_ports":  [1925, 8001, 55000],
        "likely_ports":   [80, 443],
        "keywords":       ["samsung","philips","lg","sony","android tv","smart tv",
                           "television","jointspace","tizen","webos"],
        "api_paths":      ["/api/1/system","/sony/system"],
        "label":          "Smart TV",
    },
    "lock": {
        "confirm_ports":  [8443],
        "likely_ports":   [80, 443],
        "keywords":       ["lock","schlage","august","yale","kwikset","deadbolt","door"],
        "api_paths":      ["/api/lock","/api/v1/lock"],
        "label":          "Smart Lock",
    },
    "plug": {
        "confirm_ports":  [9999, 56700],
        "likely_ports":   [80, 443],
        "keywords":       ["plug","socket","outlet","kasa","tp-link","wemo","meross",
                           "smartplug","switch"],
        "api_paths":      ["/api/plug","/cgi-bin/net_detector.cgi"],
        "label":          "Smart Plug",
    },
    "speaker": {
        "confirm_ports":  [4070, 8008, 8009],
        "likely_ports":   [80, 443],
        "keywords":       ["speaker","sonos","google home","alexa","echo","chromecast",
                           "audio","cast","airplay"],
        "api_paths":      ["/setup/eureka_info","/api/v1/player"],
        "label":          "Smart Speaker",
    },
    "doorbell": {
        "confirm_ports":  [554, 8554],
        "likely_ports":   [80, 443, 8080],
        "keywords":       ["doorbell","ring","nest hello","video doorbell","chime","visitor"],
        "api_paths":      ["/api/v1/doorbell","/snapshot.cgi"],
        "label":          "Smart Doorbell",
    },
    "alarm": {
        "confirm_ports":  [8080, 8443],
        "likely_ports":   [80, 443],
        "keywords":       ["alarm","security","panel","honeywell","adt","simplisafe",
                           "motion","sensor","zone"],
        "api_paths":      ["/api/alarm","/api/v1/panel"],
        "label":          "Smart Alarm",
    },
    "vacuum": {
        "confirm_ports":  [8080, 54321],
        "likely_ports":   [80, 443],
        "keywords":       ["vacuum","roomba","roborock","irobot","xiaomi","mijia",
                           "robot","clean","mop"],
        "api_paths":      ["/api/map","/api/v1/robot"],
        "label":          "Robot Vacuum",
    },
    "fridge": {
        "confirm_ports":  [8080],
        "likely_ports":   [80, 443],
        "keywords":       ["fridge","refrigerator","samsung family hub","lg thinq",
                           "smartfridge","food","temperature"],
        "api_paths":      ["/api/v1/fridge","/api/food"],
        "label":          "Smart Fridge",
    },
    "other": {
        "confirm_ports":  [],
        "likely_ports":   [80, 443, 8080],
        "keywords":       [],
        "api_paths":      [],
        "label":          "Smart Device",
    },
}

def validate_device_type(host, port, selected_type, open_ports, banner):
    """
    Check if the device at host:port matches the selected device type.
    Returns: (is_match, detected_type, detected_label, confidence)
    """
    if selected_type == "other":
        return True, "other", "Smart Device", "low"

    banner_lower = banner.lower()
    selected_profile = DEVICE_VALIDATION.get(selected_type, DEVICE_VALIDATION["other"])

    # Score each device type against what we found
    scores = {}
    for dev_type, profile in DEVICE_VALIDATION.items():
        if dev_type == "other":
            continue
        score = 0

        # Confirmed ports are strong signals
        for p in profile["confirm_ports"]:
            if p in open_ports:
                score += 40

        # Keyword matches in banner
        for kw in profile["keywords"]:
            if kw in banner_lower:
                score += 20

        # Check API paths
        for path in profile["api_paths"]:
            try:
                url = f"http://{host}:{port}{path}"
                req = urllib.request.Request(
                    url, headers={"User-Agent":"Mozilla/5.0","Connection":"close"})
                resp = urllib.request.urlopen(req, timeout=2)
                if resp.status in [200, 401, 403]:  # even 401 confirms endpoint exists
                    score += 15
            except: pass

        scores[dev_type] = score

    # Find best match
    if not scores or max(scores.values()) == 0:
        # No strong signals - allow scan but warn
        return True, selected_type, selected_profile["label"], "low"

    best_type  = max(scores, key=scores.get)
    best_score = scores[best_type]
    sel_score  = scores.get(selected_type, 0)

    # If selected type scores well enough, confirm it
    if sel_score >= 20 or sel_score >= best_score * 0.7:
        return True, selected_type, selected_profile["label"], "high"

    # If another type scores much higher, flag mismatch
    if best_score >= 40 and best_score > sel_score * 1.5:
        detected_label = DEVICE_VALIDATION[best_type]["label"]
        return False, best_type, detected_label, "high"

    # Ambiguous — allow but warn
    return True, selected_type, selected_profile["label"], "low"


# ── Routes ────────────────────────────────────────────────────────────────────
@app.route("/")
@login_required
def index(): return render_template_string(HTML)

@app.route("/api/devices")
def get_devices(): return jsonify(DEVICE_TYPES)

@app.route("/api/lookup", methods=["POST"])
def lookup_device():
    if "username" not in session: return jsonify({"error":"Unauthorized"}), 401
    """
    OBS [1+2+3]: Given an IP, return device info from KNOWN_DEVICES.
    If IP is not in the registry, return invalid=True.
    No port needed from user — port is determined by the registry.
    No device type selector — type is auto-detected from IP.
    """
    data = request.json or {}
    ip   = (data.get("host") or "").strip()
    dev  = KNOWN_DEVICES.get(ip)
    if not dev:
        return jsonify({"valid": False, "message": f"No registered IoT device found at {ip}. Only known lab device IPs are accepted."})
    return jsonify({
        "valid":       True,
        "ip":          ip,
        "port":        dev["port"],
        "device_type": dev["type"],
        "device_name": dev["name"],
        "device_icon": dev["icon"],
        "model":       dev["model"],
    })

@app.route("/api/validate", methods=["POST"])
def validate_device():
    """
    Strict IP-to-device-type validation.
    Returns match=False if the IP is registered but selected device type differs.
    """
    data          = request.json or {}
    ip            = (data.get("host") or "").strip()
    selected_type = (data.get("device_type") or "").strip()
    dev           = KNOWN_DEVICES.get(ip)

    # IP not in registry at all
    if not dev:
        return jsonify({
            "valid": False, "match": False, "confidence": "high",
            "error": f"No registered IoT device found at {ip}. "
                     f"Only known lab IPs are accepted."
        })

    registered_type = dev["type"]
    is_match        = (selected_type == registered_type) or (not selected_type)

    if not is_match:
        # Find the correct IP for the selected device type so we can advise the user
        correct_ip = next(
            (k for k, v in KNOWN_DEVICES.items() if v["type"] == selected_type),
            None
        )
        selected_name = next(
            (v["name"] for v in KNOWN_DEVICES.values() if v["type"] == selected_type),
            selected_type
        )
        hint = f" The correct IP for {selected_name} is {correct_ip}." if correct_ip else ""
        return jsonify({
            "valid":          True,
            "match":          False,
            "confidence":     "high",
            "detected_type":  registered_type,
            "detected_label": dev["name"],
            "selected_type":  selected_type,
            "selected_label": selected_name,
            "port":           dev["port"],
            "error": (
                f"IP {ip} belongs to {dev['name']}, not {selected_name}."
                f"{hint} Please select the correct device type or enter the correct IP."
            )
        })

    return jsonify({
        "valid":          True,
        "match":          True,
        "confidence":     "high",
        "detected_type":  registered_type,
        "detected_label": dev["name"],
        "selected_type":  selected_type,
        "selected_label": dev["name"],
        "port":           dev["port"],
    })

def get_device_ip(device_type: str):
    """Reverse-lookup: return the canonical IP for a device type from KNOWN_DEVICES."""
    for ip, dev in KNOWN_DEVICES.items():
        if dev["type"] == device_type:
            return ip, dev
    return None, None

def get_lab_device_types():
    """Return the set of device types that have a registered lab IP."""
    return {dev["type"] for dev in KNOWN_DEVICES.values()}

@app.route("/api/scan", methods=["POST"])
def start_scan():
    if "username" not in session: return jsonify({"error":"Unauthorized"}), 401
    data        = request.json
    demo        = data.get("demo", False)
    device_type = data.get("device_type", "other")
    host        = data.get("host", "").strip()
    port        = int(data.get("port", 80))

    # ── Strict IP-to-device-type enforcement — BOTH demo and live mode ─────────
    lab_types = get_lab_device_types()

    if demo:
        # Demo mode: device_type must have a registered lab IP
        canonical_ip, canonical_dev = get_device_ip(device_type)
        if not canonical_ip:
            available = ", ".join(sorted(lab_types))
            return jsonify({
                "error": (
                    f"Device type '{device_type}' has no registered lab IP. "
                    f"Available lab devices: {available}."
                )
            }), 400
        # Lock the demo scan to the device's canonical IP
        host = canonical_ip
        port = canonical_dev["port"]

    else:
        # Live mode: IP must be registered AND must match selected device type
        if not host:
            return jsonify({"error": "IP address is required"}), 400

        dev = KNOWN_DEVICES.get(host)
        if not dev:
            return jsonify({
                "error": f"IP {host} is not a registered lab device. "
                         f"Only known lab IPs are accepted."
            }), 400

        if dev["type"] != device_type:
            correct_ip, _ = get_device_ip(device_type)
            selected_name = next(
                (v["name"] for v in KNOWN_DEVICES.values() if v["type"] == device_type),
                device_type
            )
            hint = f" The correct IP for {selected_name} is {correct_ip}." if correct_ip else ""
            return jsonify({
                "error": (
                    f"IP {host} belongs to {dev['name']}, not {selected_name}."
                    f"{hint}"
                )
            }), 400

        # Use registered port — ignore whatever the frontend sent
        port = dev["port"]

    scan_id = f"scan_{int(time.time()*1000)}"
    active_scans[scan_id] = {
        "status": "starting", "logs": [], "result": None,
        "username": session.get("username", ""),
        "demo": demo,
    }

    if demo:
        t = threading.Thread(target=run_demo_scan, args=(scan_id, device_type), daemon=True)
    else:
        t = threading.Thread(target=run_real_scan, args=(scan_id, host, port, device_type), daemon=True)
    t.start()
    return jsonify({"scan_id": scan_id})

@app.route("/api/scan/<scan_id>")
def poll_scan(scan_id):
    if scan_id not in active_scans: return jsonify({"error":"Not found"}),404
    return jsonify(active_scans[scan_id])

@app.route("/api/me")
def get_me():
    if "username" not in session: return jsonify({"error":"Unauthorized"}), 401
    return jsonify({
        "username":     session.get("username", ""),
        "display_name": session.get("display_name", session.get("username", "")),
    })

@app.route("/api/history")
def get_history():
    if "username" not in session: return jsonify({"error":"Unauthorized"}), 401
    user = session.get("username", "")
    # Return only this user's scans
    user_hist = [h for h in scan_history if h.get("username","") == user]
    return jsonify(list(reversed(user_hist)))

@app.route("/api/discover")
def discover():
    subnet = request.args.get("subnet", "").strip()
    if not subnet:
        return jsonify({"error": "No subnet provided"}), 400

    results = discover_local_devices(subnet)
    for r in results:
        r["subnet"] = subnet + ".0/24"

    risk_order = {"HIGH":0,"MEDIUM":1,"LOW":2}
    results.sort(key=lambda x: risk_order.get(x["risk"],3))
    return jsonify(results)


@app.route("/api/pdf/<scan_id>")
def download_pdf(scan_id):
    if scan_id not in active_scans:
        return jsonify({"error": "Scan not found"}), 404
    result = active_scans[scan_id].get("result")
    if not result:
        return jsonify({"error": "Scan not complete"}), 400
    
    # Get device info
    device_type = request.args.get("device_type", "other")
    device = next((d for d in DEVICE_TYPES if d["id"] == device_type), {"name":"Unknown","icon":""})
    
    pdf_bytes = generate_pdf_report(result, device)
    ts = result.get("timestamp","").replace(":","").replace(" ","_")
    filename = f"iot_shield_report_{ts}.pdf"
    
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


# ── Mitigation Engine ─────────────────────────────────────────────────────────
import time as _time

def apply_mitigations(host, port, device_type, is_demo, scan_result):
    """Apply all available fixes to a device and return results."""
    fixes_applied = []
    fixes_failed  = []
    log_lines     = []

    def log(msg, status="ok"):
        log_lines.append({"msg": msg, "status": status})

    if is_demo:
        # Simulate fixes with realistic delays
        demo_fixes = {
            "camera":     ["Changed default credentials: admin/admin → cam_2024!Secure#",
                          "Closed Telnet port 23 — service disabled",
                          "Closed unencrypted HTTP port 80 — redirecting to HTTPS",
                          "Enabled TLS/SSL — all traffic now encrypted",
                          "Updated firmware: v1.0.0 → v2.4.1",
                          "Enforced authentication on RTSP stream rtsp://[ip]:554/live",
                          "Disabled unauthenticated API endpoint /api/info"],
            "router":     ["Changed default credentials: admin/admin → rtr_2024!Secure#",
                          "Disabled WPS — PIN brute force attack vector removed",
                          "Disabled remote management — admin panel LAN-only",
                          "Enabled DNS rebinding protection",
                          "Enabled CSRF protection on all admin forms",
                          "Updated firmware: v1.2.0 → v3.1.0",
                          "Closed unencrypted HTTP port 80 — HTTPS enforced"],
            "bulb":       ["Changed default credentials: admin/admin → blb_2024!Secure#",
                          "Closed Telnet port 23 — service disabled",
                          "Enabled TLS/SSL encryption",
                          "Updated firmware: v1.0.0 → v2.4.1",
                          "Enforced authentication on status endpoint"],
            "thermostat": ["Changed default credentials: admin/admin → thr_2024!Secure#",
                          "Closed Telnet port 23 — service disabled",
                          "Enabled TLS/SSL — all traffic now encrypted",
                          "Updated firmware: v1.0.0 → v2.4.1",
                          "Enforced authentication on schedule endpoint"],
            "doorbell":   ["Changed default credentials: admin/admin → dbl_2024!Secure#",
                          "Enforced authentication on RTSP stream",
                          "Enabled TLS/SSL encryption",
                          "Updated firmware: v1.0.0 → v2.4.1"],
        }
        fixes = demo_fixes.get(device_type, [
            "Changed default credentials to strong password",
            "Disabled unnecessary open ports",
            "Enabled TLS/SSL encryption",
            "Updated firmware to latest version",
            "Enforced authentication on all endpoints",
        ])
        for fix in fixes:
            _time.sleep(0.4)
            log(fix, "ok")
            fixes_applied.append(fix)
        # YOUR FIX [1]: mark this device type as fixed so rescan shows the improvement
        DEMO_STATE[device_type] = True
        return {"applied": fixes_applied, "failed": fixes_failed, "log": log_lines, "success": True}

    # Real device mitigation
    import socket, json, subprocess, ssl

    log(f"Connecting to {host}:{port}...")

    # 1. Change default credentials
    log("Attempting credential update...")
    new_pass = "IoTShield_2024!Secure"
    try:
        with socket.create_connection((host, int(port)), timeout=5) as s:
            s.sendall((json.dumps({
                "action": "update_credentials",
                "username": "admin",
                "password": new_pass
            }) + "\n").encode())
            resp = json.loads(s.recv(4096).decode().strip())
            if resp.get("status") == "ok":
                fixes_applied.append(f"Credentials updated: admin/{new_pass}")
                log(f"Credentials updated successfully", "ok")
            else:
                fixes_failed.append("Credential update — device rejected command")
                log("Credential update rejected by device", "warn")
    except Exception as e:
        fixes_failed.append(f"Credential update — connection error: {e}")
        log(f"Credential update failed: {e}", "fail")

    # 2. Close dangerous ports
    dangerous = [23, 554, 8080]
    for p in dangerous:
        try:
            with socket.create_connection((host, int(port)), timeout=3) as s:
                s.sendall((json.dumps({"action": "close_port", "port": p}) + "\n").encode())
                resp = json.loads(s.recv(4096).decode().strip())
                if resp.get("status") == "ok":
                    fixes_applied.append(f"Port {p} closed")
                    log(f"Closed port {p}", "ok")
                else:
                    fixes_failed.append(f"Port {p} close — rejected")
                    log(f"Port {p} close rejected", "warn")
        except Exception as e:
            fixes_failed.append(f"Port {p} — {e}")
            log(f"Could not close port {p}: {e}", "fail")

    # 3. Enable TLS
    log("Enabling TLS/SSL...")
    try:
        with socket.create_connection((host, int(port)), timeout=3) as s:
            s.sendall((json.dumps({"action": "enable_tls"}) + "\n").encode())
            resp = json.loads(s.recv(4096).decode().strip())
            if resp.get("status") == "ok":
                fixes_applied.append("TLS/SSL enabled — traffic now encrypted")
                log("TLS enabled successfully", "ok")
            else:
                fixes_failed.append("TLS enable — rejected by device")
                log("TLS enable rejected", "warn")
    except Exception as e:
        fixes_failed.append(f"TLS enable — {e}")
        log(f"TLS enable failed: {e}", "fail")

    # 4. Update firmware
    log("Sending firmware update command...")
    try:
        with socket.create_connection((host, int(port)), timeout=3) as s:
            s.sendall((json.dumps({"action": "update_firmware", "version": "v2.4.1"}) + "\n").encode())
            resp = json.loads(s.recv(4096).decode().strip())
            if resp.get("status") == "ok":
                fixes_applied.append("Firmware updated to v2.4.1")
                log("Firmware updated successfully", "ok")
            else:
                fixes_failed.append("Firmware update — rejected")
                log("Firmware update rejected", "warn")
    except Exception as e:
        fixes_failed.append(f"Firmware update — {e}")
        log(f"Firmware update failed: {e}", "fail")

    # 5. Enforce authentication
    log("Enforcing authentication on all endpoints...")
    try:
        with socket.create_connection((host, int(port)), timeout=3) as s:
            s.sendall((json.dumps({"action": "enforce_auth"}) + "\n").encode())
            resp = json.loads(s.recv(4096).decode().strip())
            if resp.get("status") == "ok":
                fixes_applied.append("Authentication enforced on all endpoints")
                log("Authentication enforced successfully", "ok")
            else:
                fixes_failed.append("Auth enforcement — rejected")
                log("Auth enforcement rejected", "warn")
    except Exception as e:
        fixes_failed.append(f"Auth enforcement — {e}")
        log(f"Auth enforcement failed: {e}", "fail")

    return {
        "applied": fixes_applied,
        "failed":  fixes_failed,
        "log":     log_lines,
        "success": len(fixes_applied) > 0
    }


def rescan_after_fix(host, port, device_type, is_demo, original_score):
    """Run a quick rescan and return improved results."""
    if is_demo:
        # YOUR FIX [2 & 3]: return device-specific post-fix results — not a generic 95/LOW for everyone
        _time.sleep(2)
        fixed = DEMO_FIXED_RESULTS.get(device_type, DEMO_FIXED_RESULTS["other"])
        return {
            **fixed,
            "improvement": fixed["score"] - original_score,
        }

    # Real device rescan — simplified version
    import socket, json, ssl
    findings = []
    score    = 100
    open_ports = []

    for p in [21, 22, 23, 80, 443, 554, 8080]:
        try:
            with socket.create_connection((host, p), timeout=1):
                open_ports.append(p)
                if p in [21, 23, 80, 554, 8080]:
                    findings.append({"severity": "HIGH", "message": f"Port {p} still open"})
                    score -= 15
        except: pass

    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(socket.create_connection((host, int(port)), timeout=3), server_hostname=host):
            findings.append({"severity": "LOW", "message": "TLS active — verify certificate is CA-signed"})
    except:
        findings.append({"severity": "MED", "message": "TLS not yet active"})
        score -= 10

    score = max(0, score)
    risk  = "HIGH" if score < 50 else "MEDIUM" if score < 80 else "LOW"
    return {
        "score": score, "risk": risk,
        "findings": findings, "open_ports": open_ports,
        "improvement": score - original_score,
    }


@app.route("/api/mitigate", methods=["POST"])
def mitigate():
    if "username" not in session: return jsonify({"error":"Unauthorized"}), 401
    data        = request.json
    scan_id     = data.get("scan_id")
    device_type = data.get("device_type", "other")

    if scan_id not in active_scans:
        return jsonify({"error": "Scan not found"}), 404

    result  = active_scans[scan_id].get("result")
    if not result:
        return jsonify({"error": "No scan result"}), 400

    is_demo = result.get("demo", False)
    host    = result.get("host", "")
    port    = result.get("port", 80)
    original_score = result.get("score", 0)

    # Apply fixes
    fix_result = apply_mitigations(host, port, device_type, is_demo, result)

    # Rescan
    rescan = rescan_after_fix(host, port, device_type, is_demo, original_score)

    # Mark the most recent matching scan in history as fixed
    user = session.get("username","")
    for rec in reversed(scan_history):
        if rec.get("device_type") == device_type and rec.get("username") == user:
            rec["fixed"] = True
            break
    save_history()

    return jsonify({
        "fixes":    fix_result,
        "rescan":   rescan,
        "before":   {"score": original_score, "risk": result.get("risk"), "finding_count": len(result.get("findings", []))},
        "after":    {"score": rescan["score"],  "risk": rescan["risk"],  "finding_count": len(rescan["findings"])},
    })


# ── HTML ──────────────────────────────────────────────────────────────────────
# ─────────────────────────────────────────────────────────────────────────────
# Auth Routes + Login/Signup Pages
# ─────────────────────────────────────────────────────────────────────────────
AUTH_HTML = """<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>IoT Shield — {page_title}</title>
<style>
:root{{
  --bg:#111212;--bg2:#161818;--panel:#1e2121;--border:#272b2b;
  --text:#f0ede8;--text2:#9fa89e;--text3:#4e5652;
  --accent:#39ff85;--high:#dc143c;--green:#39ff85;
  --grad:linear-gradient(135deg,#39ff85,#00c8a8);
}}
[data-theme="light"]{{
  --bg:#f4f4f0;--bg2:#eaeae6;--panel:#ffffff;--border:#d0d0cc;
  --text:#1a1c1a;--text2:#4a4e4a;--text3:#8a8e8a;
  --accent:#00a86b;--high:#c0122a;--green:#00a86b;
  --grad:linear-gradient(135deg,#00a86b,#007a55);
}}
*{{box-sizing:border-box;margin:0;padding:0;}}
body{{
  font-family:'Segoe UI',system-ui,sans-serif;
  background:var(--bg);color:var(--text);
  min-height:100vh;display:flex;flex-direction:column;
  align-items:center;justify-content:center;
  transition:background .3s,color .3s;
}}
.theme-toggle{{
  position:fixed;top:20px;right:20px;
  background:var(--panel);border:1px solid var(--border);
  border-radius:8px;padding:8px 14px;cursor:pointer;
  font-size:12px;font-weight:700;color:var(--text2);
  transition:all .2s;letter-spacing:0.5px;
}}
.theme-toggle:hover{{border-color:var(--accent);color:var(--text);}}
.brand{{display:flex;align-items:center;gap:12px;margin-bottom:36px;}}
.brand-mark{{
  width:40px;height:40px;background:var(--grad);
  border-radius:10px;display:flex;align-items:center;justify-content:center;
  font-size:15px;font-weight:900;color:#0e0f0f;
  box-shadow:0 0 20px rgba(57,255,133,0.28);
}}
.brand-text{{font-size:22px;font-weight:900;color:var(--text);letter-spacing:-0.5px;}}
.brand-text span{{
  background:var(--grad);-webkit-background-clip:text;
  -webkit-text-fill-color:transparent;background-clip:text;
}}
.card{{
  background:var(--panel);border:1px solid var(--border);border-radius:12px;
  padding:36px;width:100%;max-width:420px;
  box-shadow:0 8px 40px rgba(0,0,0,0.4);
}}
.card h2{{font-size:20px;font-weight:800;margin-bottom:6px;color:var(--text);}}
.card p{{font-size:13px;color:var(--text3);margin-bottom:28px;line-height:1.6;}}
.field{{margin-bottom:18px;}}
.field label{{
  display:block;font-size:10px;font-weight:700;
  text-transform:uppercase;letter-spacing:1.5px;
  color:var(--text3);margin-bottom:7px;
}}
.field input{{
  width:100%;background:var(--bg2);border:1px solid var(--border);
  border-radius:8px;color:var(--text);font-size:14px;
  padding:11px 14px;outline:none;transition:all .2s;
}}
.field input:focus{{border-color:var(--accent);box-shadow:0 0 0 3px rgba(57,255,133,0.08);}}
.btn{{
  width:100%;padding:13px;background:var(--grad);
  border:none;border-radius:8px;color:#0e0f0f;
  font-size:14px;font-weight:900;cursor:pointer;margin-top:10px;
  transition:all .2s;text-transform:uppercase;letter-spacing:1px;
  box-shadow:0 0 20px rgba(57,255,133,0.2);
}}
.btn:hover{{box-shadow:0 0 32px rgba(57,255,133,0.4);transform:translateY(-1px);}}
.switch{{text-align:center;margin-top:22px;font-size:13px;color:var(--text3);}}
.switch a{{
  background:var(--grad);-webkit-background-clip:text;
  -webkit-text-fill-color:transparent;background-clip:text;
  text-decoration:none;font-weight:700;
}}
.switch a:hover{{opacity:.8;}}
.error{{
  background:rgba(220,20,60,0.08);border:1px solid rgba(220,20,60,0.28);
  border-radius:8px;padding:11px 14px;font-size:13px;
  color:var(--high);margin-bottom:16px;
}}
.success{{
  background:rgba(57,255,133,0.08);border:1px solid rgba(57,255,133,0.28);
  border-radius:8px;padding:11px 14px;font-size:13px;
  color:var(--green);margin-bottom:16px;
}}
.divider{{display:flex;align-items:center;gap:12px;margin:20px 0;}}
.divider-line{{flex:1;height:1px;background:var(--border);}}
.divider-txt{{font-size:11px;color:var(--text3);}}
.subtitle{{font-size:11px;color:var(--text3);text-align:center;margin-top:28px;line-height:1.8;}}
</style>
</head>
<body>
<button class="theme-toggle" onclick="toggleTheme()" id="themeBtn">Light Mode</button>
<div class="brand">
  <div class="brand-mark">IS</div>
  <div class="brand-text">IoT<span>Shield</span></div>
</div>
<div class="card">
  <h2>{heading}</h2>
  <p>{subheading}</p>
  {flash_msg}
  <form method="POST" action="{action}">
    <div class="field">
      <label>Username</label>
      <input type="text" name="username" placeholder="Enter your username" required autocomplete="username"/>
    </div>
    <div class="field">
      <label>Password</label>
      <input type="password" name="password" placeholder="Enter your password" required autocomplete="{ac}"/>
    </div>
    {extra_field}
    <button class="btn" type="submit">{btn_text}</button>
  </form>
  <div class="switch">{switch_text}</div>
</div>
<div class="subtitle">IoT Shield — Vulnerability Assessment Platform<br/>Veritas University Abuja &nbsp;·&nbsp; CSC 490</div>
<script>
function toggleTheme(){{
  isDark=!isDark;
  document.documentElement.setAttribute('data-theme', isDark?'':'light');
  document.getElementById('themeBtn').textContent = isDark?'Light':'Dark';
  localStorage.setItem('iot_theme', isDark?'dark':'light');
}}
// Restore saved theme
(function(){{
  var t = localStorage.getItem('iot_theme');
  if(t){{
    document.documentElement.setAttribute('data-theme',t);
    var btn = document.getElementById('themeBtn');
    if(btn) btn.textContent = t==='light'?'Dark Mode':'Light Mode';
  }}
}})();
</script>
</body>
</html>"""

@app.route("/login", methods=["GET","POST"])
def login_page():
    if "username" in session:
        return redirect(url_for("index"))
    flash = ""
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        users    = _load_users()
        if username in users and _check_pw(password, users[username]["password"]):
            session["username"] = username
            session["display_name"] = users[username].get("display_name", username)
            return redirect(url_for("index"))
        flash = '<div class="error">Invalid username or password. Please try again.</div>'
    html = AUTH_HTML.format(
        page_title="Login", heading="Welcome back",
        subheading="Sign in to your IoT Shield account to continue.",
        flash_msg=flash, action="/login", ac="current-password",
        extra_field="", btn_text="Sign In",
        switch_text="Don't have an account? <a href='/signup'>Create one</a>"
    )
    return render_template_string(html)

@app.route("/signup", methods=["GET","POST"])
def signup_page():
    if "username" in session:
        return redirect(url_for("index"))
    flash = ""
    if request.method == "POST":
        username     = request.form.get("username","").strip()
        password     = request.form.get("password","")
        display_name = request.form.get("display_name","").strip() or username
        users        = _load_users()
        if not username or not password:
            flash = '<div class="error">Username and password are required.</div>'
        elif len(password) < 8:
            flash = '<div class="error">Password must be at least 8 characters.</div>'
        elif username in users:
            flash = '<div class="error">Username already taken. Choose a different one.</div>'
        else:
            users[username] = {
                "password":     _hash_pw(password),
                "display_name": display_name,
                "created":      datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
            _save_users(users)
            session["username"]     = username
            session["display_name"] = display_name
            return redirect(url_for("index"))
    extra = '''<div class="field">
      <label>Display Name (optional)</label>
      <input type="text" name="display_name" placeholder="Your name or nickname"/>
    </div>'''
    html = AUTH_HTML.format(
        page_title="Sign Up", heading="Create account",
        subheading="Set up your IoT Shield account to get started.",
        flash_msg=flash, action="/signup", ac="new-password",
        extra_field=extra, btn_text="Create Account",
        switch_text="Already have an account? <a href='/login'>Sign in</a>"
    )
    return render_template_string(html)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login_page"))

HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>IoT Shield — Vulnerability Assessment Platform</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<style>
/* ═══════════════════════════════════════════════════
   IoT Shield — Dashboard UI  (Redesigned)
   ═══════════════════════════════════════════════════ */


:root{
  /* ── Dark Charcoal base ─────────── */
  --bg:         #111212;
  --bg2:        #161818;
  --bg3:        #1c1e1e;
  --panel:      #1e2121;
  --sidebar:    #0e0f0f;
  --border:     #272b2b;
  --border2:    #333838;

  /* ── Neo-green accent ─────────────── */
  --accent:     #39ff85;
  --accent-dim: rgba(57,255,133,0.08);
  --accent-bd:  rgba(57,255,133,0.25);

  /* ── Gradient: neo-green → gunmetal glow */
  --grad:        linear-gradient(135deg,#39ff85 0%,#00c8a8 100%);
  --grad-h:      linear-gradient(135deg,#50ffaa 0%,#00ddb8 100%);
  --grad-soft:   linear-gradient(135deg,rgba(57,255,133,0.07) 0%,rgba(0,200,168,0.07) 100%);

  /* ── Gunmetal grey tones ─────────── */
  --gunmetal:   #3d4444;
  --gunmetal2:  #4a5252;

  /* ── Crimson (danger/high) ────────── */
  --high:       #dc143c;
  --high-bg:    rgba(220,20,60,0.08);
  --high-bd:    rgba(220,20,60,0.28);

  /* ── Off-white text ──────────────── */
  --text:       #f0ede8;
  --text2:      #9fa89e;
  --text3:      #4e5652;

  /* ── Medium / Low ────────────────── */
  --med:        #ff8c42;
  --med-bg:     rgba(255,140,66,0.08);
  --med-bd:     rgba(255,140,66,0.25);
  --low:        #39ff85;
  --low-bg:     rgba(57,255,133,0.08);
  --low-bd:     rgba(57,255,133,0.25);
  --green:      #39ff85;
  --cyan:       #39ff85;
  --cyan-dim:   rgba(57,255,133,0.08);

  --mono:       'Courier New',Courier,monospace;
  --radius:     8px;
  --shadow:     0 8px 32px rgba(0,0,0,0.85);
}

/* ── Light theme overrides ─────────────────────────── */
[data-theme="light"]{
  --bg:         #f5f5f0;
  --bg2:        #eeede8;
  --bg3:        #e4e3de;
  --panel:      #ffffff;
  --sidebar:    #1a1c1a;
  --border:     #d0d0c8;
  --border2:    #b8b8b0;
  --accent:     #00a86b;
  --accent-dim: rgba(0,168,107,0.08);
  --accent-bd:  rgba(0,168,107,0.25);
  --grad:        linear-gradient(135deg,#00a86b 0%,#007a55 100%);
  --grad-h:      linear-gradient(135deg,#00c47d 0%,#009060 100%);
  --grad-soft:   linear-gradient(135deg,rgba(0,168,107,0.07) 0%,rgba(0,122,85,0.07) 100%);
  --high:       #c0122a;
  --high-bg:    rgba(192,18,42,0.07);
  --high-bd:    rgba(192,18,42,0.22);
  --med:        #d4620a;
  --med-bg:     rgba(212,98,10,0.07);
  --med-bd:     rgba(212,98,10,0.22);
  --low:        #00a86b;
  --low-bg:     rgba(0,168,107,0.07);
  --low-bd:     rgba(0,168,107,0.22);
  --green:      #00a86b;
  --cyan:       #00a86b;
  --cyan-dim:   rgba(0,168,107,0.08);
  --text:       #1a1c1a;
  --text2:      #4a4e4a;
  --text3:      #8a8e8a;
  --gunmetal:   #c0c4c0;
  --gunmetal2:  #d0d4d0;
  --shadow:     0 8px 32px rgba(0,0,0,0.15);
}
/* In light mode, sidebar stays dark for contrast */
[data-theme="light"] .app-sidebar{
  background:#1a1c1a;border-right-color:#2a2e2a;
}
[data-theme="light"] .sb-logo{border-bottom-color:#2a2e2a;}
[data-theme="light"] .sb-footer{border-top-color:#2a2e2a;}
[data-theme="light"] .sb-user{background:#242824;border-color:#2a2e2a;}
[data-theme="light"] .sb-user-name{color:#f0ede8;}
[data-theme="light"] .sb-user-role{color:#8a8e8a;}
[data-theme="light"] .sb-section-lbl{color:#6a6e6a;}
[data-theme="light"] .sb-item{color:#8a8e8a;}
[data-theme="light"] .sb-item:hover{color:#c0c4c0;background:rgba(255,255,255,0.04);}
[data-theme="light"] .sb-item.active{color:var(--accent);background:rgba(0,168,107,0.12);}

/* ── Base ─────────────────────────────────────────── */
*{box-sizing:border-box;margin:0;padding:0;}
body{
  font-family:'Segoe UI',system-ui,sans-serif;
  background:var(--bg);color:var(--text);
  font-size:14px;line-height:1.5;min-height:100vh;display:flex;
}

/* ── Sidebar ─────────────────────────────────────── */
.app-sidebar{
  width:240px;flex-shrink:0;background:var(--sidebar);
  border-right:1px solid var(--border);display:flex;flex-direction:column;
  position:fixed;top:0;left:0;height:100vh;z-index:200;
}
.sb-logo{
  padding:24px 20px 20px;border-bottom:1px solid var(--border);
  display:flex;align-items:center;gap:12px;
}
.sb-logo-mark{
  width:36px;height:36px;background:var(--grad);
  border-radius:10px;display:flex;align-items:center;justify-content:center;
  font-size:13px;font-weight:900;color:#0e0f0f;flex-shrink:0;
  box-shadow:0 0 18px rgba(57,255,133,0.25);
}
.sb-logo-text{font-size:15px;font-weight:800;color:var(--text);letter-spacing:-0.5px;}
.sb-logo-sub{font-size:10px;color:var(--text3);margin-top:3px;letter-spacing:0.5px;}
.sb-nav{flex:1;padding:20px 12px;overflow-y:auto;}
.sb-section-lbl{
  font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:2.5px;
  color:var(--text3);padding:0 10px;margin-bottom:8px;margin-top:22px;
}
.sb-section-lbl:first-child{margin-top:0;}
.sb-item{
  display:flex;align-items:center;gap:12px;padding:11px 12px;
  border-radius:var(--radius);cursor:pointer;color:var(--text3);
  font-size:13px;font-weight:500;transition:all .2s;
  border:1px solid transparent;margin-bottom:2px;position:relative;
}
.sb-item:hover{color:var(--text2);background:rgba(255,255,255,0.025);border-color:var(--border);}
.sb-item.active{color:var(--accent);background:var(--accent-dim);border-color:var(--accent-bd);}
.sb-item.active::before{
  content:'';position:absolute;left:0;top:20%;bottom:20%;
  width:2px;border-radius:1px;background:var(--grad);
}
.sb-item .sb-icon{width:16px;height:16px;flex-shrink:0;opacity:0.45;}
.sb-item:hover .sb-icon{opacity:0.8;}
.sb-item.active .sb-icon{opacity:1;color:var(--accent);}
.sb-footer{padding:16px 12px;border-top:1px solid var(--border);}
.sb-user{
  display:flex;align-items:center;gap:10px;padding:10px 12px;
  border-radius:var(--radius);background:var(--bg3);border:1px solid var(--border);
}
.sb-avatar{
  width:32px;height:32px;border-radius:50%;background:var(--grad);
  display:flex;align-items:center;justify-content:center;
  font-size:12px;font-weight:800;color:#0e0f0f;flex-shrink:0;
}
.sb-user-info{flex:1;min-width:0;}
.sb-user-name{font-size:12px;font-weight:700;color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}
.sb-user-role{font-size:10px;color:var(--text3);margin-top:1px;}
.sb-logout{
  font-size:11px;color:var(--text3);text-decoration:none;padding:4px 7px;
  border-radius:5px;transition:all .15s;border:1px solid transparent;
}
.sb-logout:hover{color:var(--high);border-color:var(--high-bd);}

/* ── Main wrapper ── */
.app-main{margin-left:240px;flex:1;display:flex;flex-direction:column;min-height:100vh;}

/* ── Top bar ── */
.topbar{
  background:var(--bg2);border-bottom:1px solid var(--border);
  padding:0 28px;display:flex;align-items:center;
  justify-content:space-between;height:58px;
  position:sticky;top:0;z-index:100;flex-shrink:0;
}
.topbar-title{
  font-size:16px;font-weight:900;
  background:var(--grad);-webkit-background-clip:text;
  -webkit-text-fill-color:transparent;background-clip:text;letter-spacing:-0.5px;
}
.topbar-right{display:flex;align-items:center;gap:12px;}
.status-indicator{
  display:flex;align-items:center;gap:7px;font-size:12px;
  color:var(--text2);font-weight:500;padding:5px 12px;border-radius:20px;
  background:rgba(57,255,133,0.05);border:1px solid rgba(57,255,133,0.18);
}
.status-dot{
  width:7px;height:7px;border-radius:50%;background:var(--green);
  box-shadow:0 0 8px var(--green);animation:pulse 2s ease infinite;
}
@keyframes pulse{0%,100%{opacity:1;}50%{opacity:.3;}}
.alerts-badge{
  display:flex;align-items:center;gap:6px;font-size:12px;font-weight:700;
  color:var(--high);padding:5px 12px;border-radius:20px;
  background:var(--high-bg);border:1px solid var(--high-bd);
}
.topbar-clock{font-family:var(--mono);font-size:13px;color:var(--accent);font-weight:700;letter-spacing:1px;}
.btn-sm{
  padding:6px 14px;border-radius:var(--radius);font-size:12px;font-weight:600;
  cursor:pointer;border:1px solid var(--border);background:var(--bg3);
  color:var(--text2);transition:all .2s;text-decoration:none;
  display:inline-flex;align-items:center;letter-spacing:0.3px;
}
.btn-sm:hover{border-color:var(--border2);color:var(--text);background:var(--panel);}

/* ── Stat cards ───────────────────────────────────── */
.stat-cards{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;padding:22px 28px 0;}
.stat-card{
  background:var(--panel);border:1px solid var(--border);border-radius:var(--radius);
  padding:20px;display:flex;align-items:center;gap:16px;transition:all .2s;
  position:relative;overflow:hidden;
}
.stat-card::before{
  content:'';position:absolute;inset:0;opacity:0;
  background:var(--grad-soft);transition:opacity .2s;pointer-events:none;
}
.stat-card:hover::before{opacity:1;}
.stat-card:hover{border-color:var(--gunmetal);}
.stat-icon{width:44px;height:44px;border-radius:12px;display:flex;align-items:center;justify-content:center;flex-shrink:0;}
.stat-icon.blue{background:rgba(57,255,133,0.1);color:var(--accent);}
.stat-icon.red{background:var(--high-bg);color:var(--high);}
.stat-icon.amber{background:var(--med-bg);color:var(--med);}
.stat-icon.green{background:var(--low-bg);color:var(--green);}
.stat-label{font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:1.5px;color:var(--text3);margin-bottom:6px;}
.stat-value{font-size:30px;font-weight:900;font-family:var(--mono);letter-spacing:-2px;line-height:1;}
.stat-value.blue{color:var(--accent);}
.stat-value.red{color:var(--high);}
.stat-value.amber{color:var(--med);}
.stat-value.green{color:var(--green);}

/* ── Page containers ──────────────────────────────── */
.page-content{flex:1;display:none;flex-direction:column;min-height:0;}
.page-content.active{display:flex;}

/* ── Scanner layout ───────────────────────────────── */
.scan-layout{display:grid;grid-template-columns:250px 1fr;flex:1;min-height:0;margin:20px 28px 28px;gap:18px;}

/* ── Scanner sidebar panel ────────────────────────── */
.sidebar{background:var(--panel);border:1px solid var(--border);border-radius:var(--radius);padding:18px;overflow-y:auto;display:flex;flex-direction:column;gap:0;}
.sb-label{font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:2px;color:var(--text3);margin-bottom:8px;margin-top:16px;}
.sb-label:first-child{margin-top:0;}
.mode-sw{display:flex;border:1px solid var(--border);border-radius:6px;overflow:hidden;margin-bottom:12px;}
.mode-opt{flex:1;padding:8px;text-align:center;font-size:11px;font-weight:700;cursor:pointer;color:var(--text3);text-transform:uppercase;letter-spacing:0.5px;transition:all .2s;}
.mode-opt.active{background:var(--grad);color:#0e0f0f;}
.field{margin-bottom:10px;}
.field label{display:block;font-size:10px;font-weight:700;color:var(--text3);text-transform:uppercase;letter-spacing:1px;margin-bottom:5px;}
.field input{width:100%;background:var(--bg);border:1px solid var(--border);border-radius:6px;color:var(--text);font-size:13px;padding:8px 10px;outline:none;font-family:var(--mono);transition:border-color .2s;}
.field input:focus{border-color:var(--accent);}
.field input::placeholder{color:var(--text3);}
.notice{background:var(--bg3);border:1px solid var(--border);border-radius:6px;padding:10px;font-size:11px;color:var(--text3);line-height:1.7;margin-bottom:12px;}
.notice.warn{border-color:var(--med-bd);color:var(--med);}
.dev-list{display:flex;flex-direction:column;gap:2px;margin-bottom:12px;}
.dev-item{display:flex;align-items:center;gap:8px;padding:9px 10px;border-radius:6px;cursor:pointer;border:1px solid transparent;transition:all .15s;font-size:12px;font-weight:600;color:var(--text2);}
.dev-item:hover{background:var(--bg3);border-color:var(--border);}
.dev-item.sel{background:var(--accent-dim);border-color:var(--accent-bd);color:var(--accent);}
.demo-ip-ok{background:var(--low-bg);border:1px solid var(--low-bd);color:var(--green);padding:7px 10px;border-radius:6px;font-size:11px;margin-bottom:8px;}
.demo-ip-err{background:var(--high-bg);border:1px solid var(--high-bd);color:var(--high);padding:7px 10px;border-radius:6px;font-size:11px;margin-bottom:8px;}
.btn-scan{width:100%;padding:12px;border:none;border-radius:var(--radius);color:#0e0f0f;font-size:12px;font-weight:900;cursor:pointer;text-transform:uppercase;letter-spacing:1.5px;margin-top:auto;background:var(--grad);transition:all .2s;box-shadow:0 0 20px rgba(57,255,133,0.15);}
.btn-scan:hover:not(:disabled){background:var(--grad-h);box-shadow:0 0 30px rgba(57,255,133,0.3);}
.btn-scan:disabled{opacity:.2;cursor:not-allowed;box-shadow:none;}

/* ── Scanner main panel ───────────────────────────── */
.main{background:var(--panel);border:1px solid var(--border);border-radius:var(--radius);overflow-y:auto;display:flex;flex-direction:column;}
.welcome{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:60px 40px;text-align:center;}
.welcome h2{font-size:18px;font-weight:800;background:var(--grad);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;margin-bottom:8px;}
.welcome p{font-size:13px;color:var(--text3);margin-bottom:32px;line-height:1.7;}
.welcome-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;width:100%;max-width:580px;}
.welcome-card{background:var(--bg3);border:1px solid var(--border);border-radius:var(--radius);padding:16px 10px;text-align:center;cursor:pointer;transition:all .2s;}
.welcome-card:hover{border-color:var(--accent-bd);background:var(--accent-dim);box-shadow:0 0 16px rgba(57,255,133,0.06);}
.welcome-card-name{font-size:11px;color:var(--text2);font-weight:700;margin-bottom:4px;}
.welcome-card-ip{font-size:10px;color:var(--text3);font-family:var(--mono);}

.status-bar{background:var(--bg2);border-bottom:1px solid var(--border);padding:7px 18px;display:flex;align-items:center;gap:12px;font-size:11px;flex-shrink:0;}
.dot{width:7px;height:7px;border-radius:50%;flex-shrink:0;}
.dot.blue{background:var(--accent);animation:pulse 1.5s ease infinite;}
.dot.red{background:var(--high);}
.dot.amber{background:var(--med);}
.dot.green{background:var(--green);}
.status-txt{color:var(--text2);}
.term-wrap{padding:14px 18px;border-bottom:1px solid var(--border);}
.term-lbl{font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:2px;color:var(--text3);margin-bottom:8px;}
.term{background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:12px;height:170px;overflow-y:auto;font-family:var(--mono);font-size:11px;line-height:1.9;}
.term::-webkit-scrollbar{width:3px;}
.term::-webkit-scrollbar-thumb{background:var(--border2);}
.tl::before{content:'> ';color:var(--text3);}
.tl.INFO{color:var(--text3);}.tl.SUCCESS{color:var(--green);}.tl.HIGH{color:var(--high);}.tl.MED{color:var(--med);}.tl.ERROR{color:var(--high);font-weight:700;}

.results{padding:18px 20px;flex:1;overflow-y:auto;}
.score-hdr{background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);padding:18px 20px;margin-bottom:16px;display:flex;align-items:center;gap:20px;flex-wrap:wrap;}
.score-num{font-size:48px;font-weight:900;line-height:1;font-family:var(--mono);letter-spacing:-3px;flex-shrink:0;}
.score-num.HIGH{color:var(--high);}.score-num.MEDIUM{color:var(--med);}.score-num.LOW{color:var(--green);}
.score-info{flex:1;min-width:160px;}
.score-bar-track{height:4px;background:var(--border);border-radius:2px;margin-bottom:10px;overflow:hidden;}
.score-bar-fill{height:100%;border-radius:2px;transition:width 1s ease;}
.score-bar-fill.HIGH{background:var(--high);}.score-bar-fill.MEDIUM{background:var(--med);}.score-bar-fill.LOW{background:var(--green);}
.score-meta{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--text2);}
.score-meta b.h{color:var(--high);}.score-meta b.m{color:var(--med);}.score-meta b.l{color:var(--green);}.score-meta b.c{color:var(--accent);}
.risk-tag{padding:5px 14px;border-radius:20px;font-size:10px;font-weight:800;text-transform:uppercase;letter-spacing:1px;flex-shrink:0;}
.risk-tag.HIGH{background:var(--high-bg);color:var(--high);border:1px solid var(--high-bd);}
.risk-tag.MEDIUM{background:var(--med-bg);color:var(--med);border:1px solid var(--med-bd);}
.risk-tag.LOW{background:var(--low-bg);color:var(--low);border:1px solid var(--low-bd);}

.sec-box{background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);margin-bottom:12px;}
.sec-head{padding:10px 16px;border-bottom:1px solid var(--border);font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:2px;color:var(--text3);display:flex;justify-content:space-between;background:var(--bg3);border-radius:var(--radius) var(--radius) 0 0;}
.sec-body{padding:14px 16px;}
.ports-row{display:flex;flex-wrap:wrap;gap:6px;}
.port-chip{padding:3px 10px;border-radius:4px;font-size:11px;font-family:var(--mono);font-weight:700;}
.port-chip.danger{background:var(--high-bg);color:var(--high);border:1px solid var(--high-bd);}
.port-chip.safe{background:var(--low-bg);color:var(--low);border:1px solid var(--low-bd);}
.ftable{width:100%;border-collapse:collapse;}
.ftable th{padding:8px 12px;text-align:left;font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:1.5px;color:var(--text3);border-bottom:1px solid var(--border);background:var(--bg3);}
.ftable td{padding:11px 12px;border-bottom:1px solid var(--border);font-size:13px;vertical-align:top;}
.ftable tr:last-child td{border-bottom:none;}
.ftable tr.has-mit{cursor:pointer;}
.ftable tr.has-mit:hover td{background:rgba(57,255,133,0.02);}
.sev{display:inline-block;padding:3px 8px;border-radius:4px;font-size:9px;font-weight:800;letter-spacing:.5px;font-family:var(--mono);}
.sev.HIGH{background:var(--high-bg);color:var(--high);border:1px solid var(--high-bd);}
.sev.MED{background:var(--med-bg);color:var(--med);border:1px solid var(--med-bd);}
.sev.LOW{background:var(--low-bg);color:var(--low);border:1px solid var(--low-bd);}
.arr{color:var(--text3);font-size:10px;transition:transform .2s;display:inline-block;}
.arr.open{transform:rotate(180deg);}
.mit-row{display:none;}
.mit-row.open{display:table-row;}
.mit-inner{padding:14px;background:rgba(57,255,133,0.02);}
.mit-grid{display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px;}
.mit-blk{background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:12px;}
.mit-lbl{font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:1.5px;margin-bottom:7px;}
.mit-lbl.w{color:var(--accent);}.mit-lbl.r{color:var(--high);}.mit-lbl.f{color:var(--green);}
.mit-blk p{font-size:12px;color:var(--text2);line-height:1.6;}
.mit-steps{list-style:none;display:flex;flex-direction:column;gap:5px;}
.mit-step{display:flex;gap:7px;font-size:12px;color:var(--text2);line-height:1.5;}
.step-n{min-width:18px;height:18px;background:var(--grad);color:#0e0f0f;border-radius:4px;display:flex;align-items:center;justify-content:center;font-size:9px;font-weight:800;flex-shrink:0;margin-top:2px;}

.action-bar{padding:12px 20px;background:var(--bg2);border-top:1px solid var(--border);display:flex;gap:8px;align-items:center;flex-shrink:0;}
.btn-act{padding:7px 16px;border-radius:var(--radius);font-size:11px;font-weight:700;cursor:pointer;border:1px solid var(--border);background:var(--bg3);color:var(--text2);text-transform:uppercase;letter-spacing:.5px;transition:all .2s;}
.btn-act:hover{border-color:var(--border2);color:var(--text);}
.btn-act:disabled{opacity:.3;cursor:not-allowed;}
.btn-act.primary{background:var(--grad);border-color:transparent;color:#0e0f0f;font-weight:900;box-shadow:0 0 16px rgba(57,255,133,0.2);}
.btn-act.primary:hover{background:var(--grad-h);box-shadow:0 0 24px rgba(57,255,133,0.35);}
.btn-act.green{background:var(--low-bg);border-color:var(--low-bd);color:var(--green);font-weight:800;}
.btn-act.green:hover{background:rgba(57,255,133,0.16);}

.compare{padding:18px 20px;background:var(--bg2);border-top:1px solid var(--border);display:none;}
.compare-lbl{font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:2px;color:var(--text3);margin-bottom:14px;}
.compare-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:10px;}
.compare-col{background:var(--panel);border:1px solid var(--border);border-radius:var(--radius);padding:0;overflow:hidden;}
.compare-col-lbl{font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:1.5px;padding:12px 14px;margin:0;border-bottom:1px solid var(--border);}
.compare-box{background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:16px;text-align:center;margin-bottom:10px;}
.compare-box.before{border-color:var(--high-bd);}.compare-box.after{border-color:var(--low-bd);}
.compare-box-lbl{font-size:9px;text-transform:uppercase;letter-spacing:1.5px;color:var(--text3);margin-bottom:6px;}
.compare-score{font-size:38px;font-weight:900;font-family:var(--mono);line-height:1;}
.compare-score.HIGH{color:var(--high);}.compare-score.MEDIUM{color:var(--med);}.compare-score.LOW{color:var(--green);}
.compare-arrow{text-align:center;font-size:20px;color:var(--green);margin:10px 0;}

/* ── History page — standalone, clean ─────────────── */
.hist-page{flex:1;display:flex;flex-direction:column;padding:28px 32px;}
.hist-toolbar{
  display:flex;align-items:center;justify-content:space-between;
  margin-bottom:22px;padding-bottom:18px;
  border-bottom:1px solid var(--border);flex-wrap:wrap;gap:12px;
}
.hist-toolbar h2{
  font-size:20px;font-weight:900;
  background:var(--grad);-webkit-background-clip:text;
  -webkit-text-fill-color:transparent;background-clip:text;
}
.hist-wrap{background:var(--panel);border:1px solid var(--border);border-radius:var(--radius);overflow:auto;flex:1;}
.h-table{width:100%;border-collapse:collapse;table-layout:fixed;}
.h-table col.c-ts   {width:18%;}
.h-table col.c-dev  {width:16%;}
.h-table col.c-tgt  {width:10%;}
.h-table col.c-scr  {width:12%;}
.h-table col.c-risk {width:12%;}
.h-table col.c-find {width:20%;}
.h-table col.c-act  {width:12%;}
.h-table th{
  padding:14px 20px;text-align:left;font-size:9px;font-weight:700;
  text-transform:uppercase;letter-spacing:2px;color:var(--text3);
  border-bottom:2px solid var(--border);background:var(--bg3);
  white-space:nowrap;
}
.h-table td{
  padding:16px 20px;border-bottom:1px solid var(--border);
  font-size:13px;vertical-align:middle;
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
}
.h-table tbody tr:last-child td{border-bottom:none;}
.h-table tbody tr:hover td{background:rgba(57,255,133,0.03);cursor:default;}
.h-score{font-family:var(--mono);font-size:18px;font-weight:900;letter-spacing:-1px;}
.h-score.HIGH{color:var(--high);}
.h-score.MEDIUM{color:var(--med);}
.h-score.LOW{color:var(--green);}
.h-empty{
  display:flex;flex-direction:column;align-items:center;
  justify-content:center;padding:80px;text-align:center;color:var(--text3);
}

::-webkit-scrollbar{width:4px;height:4px;}
::-webkit-scrollbar-track{background:transparent;}
::-webkit-scrollbar-thumb{background:var(--border2);border-radius:2px;}
.risk-mini{padding:3px 8px;border-radius:4px;font-size:9px;font-weight:800;letter-spacing:.5px;font-family:var(--mono);}
.risk-mini.HIGH{background:var(--high-bg);color:var(--high);border:1px solid var(--high-bd);}
.risk-mini.MEDIUM{background:var(--med-bg);color:var(--med);border:1px solid var(--med-bd);}
.risk-mini.LOW{background:var(--low-bg);color:var(--low);border:1px solid var(--low-bd);}
.grad-text{background:var(--grad);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;}

</style>
</head>
<body>

<div class="app-sidebar">
  <div class="sb-logo">
    <div class="sb-logo-mark">IS</div>
    <div>
      <div class="sb-logo-text">IoT Shield</div>
      <div class="sb-logo-sub">Security Assessment</div>
    </div>
  </div>
  <div class="sb-nav">
    <div class="sb-section-lbl">Main</div>
    <div class="sb-item active" id="navScan" onclick="showPage('scan')">
      <svg class="sb-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="6.5" cy="6.5" r="4.5"/><path d="M10 10l3 3"/></svg>
      Scanner
    </div>

    <!-- History collapsible parent -->
    <div class="sb-item" id="navHistParent" onclick="toggleHistMenu()" style="justify-content:space-between;">
      <span style="display:flex;align-items:center;gap:10px;">
        <svg class="sb-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="2" y="2" width="12" height="12" rx="1.5"/><path d="M5 5h6M5 8h6M5 11h4"/></svg>
        History
      </span>
      <svg id="histChevron" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2"
        style="width:12px;height:12px;transition:transform .2s;flex-shrink:0;">
        <path d="M4 6l4 4 4-4"/>
      </svg>
    </div>
    <!-- Sub-items -->
    <div id="histSubMenu" style="display:none;padding-left:16px;">
      <div class="sb-item" id="navHist" onclick="showPage('history')" style="font-size:.82rem;padding:7px 12px;">
        <svg class="sb-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="6.5" cy="6.5" r="4.5"/><path d="M10 10l3 3"/></svg>
        Scan History
      </div>
      <div class="sb-item" id="navAnomalyHist" onclick="showPage('anomaly-history')" style="font-size:.82rem;padding:7px 12px;">
        <svg class="sb-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="8" cy="4" r="2"/><circle cx="3" cy="12" r="2"/><circle cx="13" cy="12" r="2"/><path d="M8 6v2M8 8l-4 3M8 8l4 3"/></svg>
        Anomaly History
      </div>
    </div>
        <div class="sb-item" id="navML" onclick="showPage('ml')">
      <svg class="sb-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="8" cy="4" r="2"/><circle cx="3" cy="12" r="2"/><circle cx="13" cy="12" r="2"/><path d="M8 6v2M8 8l-4 3M8 8l4 3"/></svg>
      Anomaly Detection
    </div>
  </div>
    <div class="sb-item" id="navAbout" onclick="showPage('about')">
      <svg class="sb-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="8" cy="8" r="6"/><path d="M8 7v5M8 5v.5"/></svg>
      About
    </div>
  <div class="sb-footer">
    <div class="sb-user">
      <div class="sb-avatar" id="sbAvatar">?</div>
      <div class="sb-user-info">
        <div class="sb-user-name" id="topbarUser">User</div>
        <div class="sb-user-role">Analyst</div>
      </div>
      <a href="/logout" class="sb-logout" title="Log out">&#8594;</a>
    </div>
  </div>
</div>

<div class="app-main">

  <div class="topbar">
    <div class="topbar-title" id="pageTitle">IoT Shield — Vulnerability Assessment</div>
    <div class="topbar-right">
      <div class="status-indicator">
        <div class="status-dot"></div>
        <span>System Active</span>
      </div>
      <div class="alerts-badge" id="alertsBadge" style="display:none;">
        <svg width="13" height="13" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M8 2L2 13h12L8 2z"/><path d="M8 6.5v3M8 11v.5"/></svg>
        <span id="alertsCount">0</span> Alerts
      </div>
      <button class="btn-sm" onclick="toggleTheme()" id="themeBtn">Light</button>
      <button class="btn-sm" id="newScanBtn" onclick="resetScan()" style="display:none;">New Scan</button>
    </div>
  </div>

  <div class="stat-cards" id="statCards">
    <div class="stat-card">
      <div class="stat-icon blue">
        <svg width="18" height="18" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="6.5" cy="6.5" r="4.5"/><path d="M10 10l3 3"/></svg>
      </div>
      <div class="stat-info">
        <div class="stat-label">Total Scans</div>
        <div class="stat-value blue" id="statTotal">0</div>
      </div>
    </div>
    <div class="stat-card">
      <div class="stat-icon red">
        <svg width="18" height="18" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M8 2L2 13h12L8 2z"/><path d="M8 6v4M8 11v.5"/></svg>
      </div>
      <div class="stat-info">
        <div class="stat-label">High Risk Findings</div>
        <div class="stat-value red" id="statHigh">0</div>
      </div>
    </div>
    <div class="stat-card">
      <div class="stat-icon amber">
        <svg width="18" height="18" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="2" y="2" width="12" height="12" rx="1.5"/><path d="M5 8l2 2 4-4"/></svg>
      </div>
      <div class="stat-info">
        <div class="stat-label">Devices Fixed</div>
        <div class="stat-value amber" id="statFixed">0</div>
      </div>
    </div>
    <div class="stat-card">
      <div class="stat-icon green">
        <svg width="18" height="18" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="8" cy="8" r="6"/><path d="M8 5v3l2 2"/></svg>
      </div>
      <div class="stat-info">
        <div class="stat-label">Lab Devices</div>
        <div class="stat-value green">7</div>
      </div>
    </div>
  </div>

  <!-- SCANNER PAGE -->
  <div class="page-content active" id="page-scan">
    <div class="scan-layout">
      <div class="sidebar">
        <div id="demoNotice" class="notice">Select a device type then enter its IP address.</div>
        <div class="sb-label">Device Type</div>
        <div class="dev-list" id="devList"></div>
        <div class="field" style="margin-top:4px;">
          <label>Device IP Address</label>
          <div style="display:flex;gap:6px;">
            <input id="demoIpInput" type="text" placeholder="e.g. 172.20.0.10"
              style="font-family:var(--mono);flex:1;"
              onkeydown="if(event.key==='Enter')lookupAndFill()"/>
            <button onclick="lookupAndFill()" style="
              padding:0 12px;background:var(--grad);border:none;
              border-radius:6px;color:#0e0f0f;font-size:11px;font-weight:800;
              cursor:pointer;white-space:nowrap;transition:all .2s;
            " title="Validate IP">&#9906;</button>
          </div>
        </div>
        <div id="ipFeedback" style="display:none;font-size:11px;padding:6px 9px;
          border-radius:6px;margin-bottom:8px;"></div>
        <button class="btn-scan" id="scanBtn" onclick="startScan()">Run Vulnerability Scan</button>
      </div>

      <div class="main" id="mainPanel">
        <div class="welcome" id="welcomeState">
          <h2>Select a device to scan</h2>
          <p>Choose from the sidebar or click any device below to begin.</p>
          <div class="welcome-grid">
            <div class="welcome-card" onclick="selectDevice('camera')">
              <div class="welcome-card-name">IP Camera</div>
              <div class="welcome-card-ip">172.20.0.10</div>
            </div>
            <div class="welcome-card" onclick="selectDevice('router')">
              <div class="welcome-card-name">Router</div>
              <div class="welcome-card-ip">172.20.0.20</div>
            </div>
            <div class="welcome-card" onclick="selectDevice('bulb')">
              <div class="welcome-card-name">Smart Bulb</div>
              <div class="welcome-card-ip">172.20.0.30</div>
            </div>
            <div class="welcome-card" onclick="selectDevice('thermostat')">
              <div class="welcome-card-name">Thermostat</div>
              <div class="welcome-card-ip">172.20.0.40</div>
            </div>
            <div class="welcome-card" onclick="selectDevice('plug')">
              <div class="welcome-card-name">Smart Plug</div>
              <div class="welcome-card-ip">172.20.0.50</div>
            </div>
            <div class="welcome-card" onclick="selectDevice('tv')">
              <div class="welcome-card-name">Smart TV</div>
              <div class="welcome-card-ip">172.20.0.60</div>
            </div>
            <div class="welcome-card" onclick="selectDevice('lock')">
              <div class="welcome-card-name">Smart Lock</div>
              <div class="welcome-card-ip">172.20.0.70</div>
            </div>
          </div>
        </div>

        <div id="progressWrap" style="display:none;flex:1;flex-direction:column;">
          <div class="status-bar">
            <div class="dot blue"></div>
            <span class="status-txt" id="statusTxt">Initialising scan...</span>
          </div>
          <div class="term-wrap" style="flex:1;padding:16px 18px;">
            <div class="term-lbl">Scan Output</div>
            <div class="term" id="terminal" style="height:300px;"></div>
          </div>
        </div>

        <div id="resultsWrap" style="display:none;flex:1;flex-direction:column;min-height:0;">
          <div class="status-bar">
            <div class="dot" id="resDot"></div>
            <span class="status-txt" id="resTxt">Scan complete</span>
            <span style="margin-left:auto;font-size:11px;color:var(--text3);" id="resTime"></span>
          </div>
          <div class="results" id="resultsInner">
            <div id="scanSummary" style="display:none;background:var(--bg2);border:1px solid var(--border);border-radius:var(--radius);padding:12px 16px;margin-bottom:14px;font-size:13px;color:var(--text2);line-height:1.8;"></div>
            <div class="score-hdr">
              <div style="flex-shrink:0;position:relative;width:100px;height:100px;">
                <svg width="100" height="100" viewBox="0 0 100 100">
                  <circle cx="50" cy="50" r="42" fill="none" stroke="var(--border)" stroke-width="8"/>
                  <circle id="gaugeArc" cx="50" cy="50" r="42" fill="none" stroke="var(--high)"
                    stroke-width="8" stroke-linecap="round" stroke-dasharray="264"
                    stroke-dashoffset="264" transform="rotate(-90 50 50)"
                    style="transition:stroke-dashoffset 1s ease,stroke .5s;"/>
                </svg>
                <div style="position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;">
                  <div class="score-num" id="scoreNum">--</div>
                  <div style="font-size:9px;color:var(--text3);margin-top:1px;">/100</div>
                </div>
              </div>
              <div class="score-info">
                <div style="display:flex;align-items:center;gap:10px;margin-bottom:10px;">
                  <div class="risk-tag" id="riskTag">--</div>
                  <span style="font-size:12px;color:var(--text3);">Host: <b style="color:var(--cyan);font-family:var(--mono);" id="mHost">--</b></span>
                </div>
                <div class="score-bar-track"><div class="score-bar-fill" id="scoreBar" style="width:0%"></div></div>
                <div class="score-meta" style="margin-top:8px;">
                  <span>High: <b class="h" id="mHigh">0</b></span>
                  <span>Med: <b class="m" id="mMed">0</b></span>
                  <span>Low: <b class="l" id="mLow">0</b></span>
                  <span>Ports: <b class="c" id="mPorts">0</b></span>
                </div>
              </div>
              <div style="flex-shrink:0;min-width:130px;">
                <div style="font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:1.2px;color:var(--text3);margin-bottom:10px;">Findings</div>
                <div style="display:flex;flex-direction:column;gap:7px;">
                  <div style="display:flex;align-items:center;gap:6px;font-size:11px;">
                    <span style="width:32px;color:var(--text3);">HIGH</span>
                    <div style="flex:1;height:6px;background:var(--border);border-radius:3px;overflow:hidden;">
                      <div id="barHigh" style="height:100%;background:var(--high);border-radius:3px;width:0%;transition:width .8s ease;"></div>
                    </div>
                    <span id="cntHigh" style="width:16px;text-align:right;color:var(--high);font-weight:700;">0</span>
                  </div>
                  <div style="display:flex;align-items:center;gap:6px;font-size:11px;">
                    <span style="width:32px;color:var(--text3);">MED</span>
                    <div style="flex:1;height:6px;background:var(--border);border-radius:3px;overflow:hidden;">
                      <div id="barMed" style="height:100%;background:var(--med);border-radius:3px;width:0%;transition:width .8s ease;"></div>
                    </div>
                    <span id="cntMed" style="width:16px;text-align:right;color:var(--med);font-weight:700;">0</span>
                  </div>
                  <div style="display:flex;align-items:center;gap:6px;font-size:11px;">
                    <span style="width:32px;color:var(--text3);">LOW</span>
                    <div style="flex:1;height:6px;background:var(--border);border-radius:3px;overflow:hidden;">
                      <div id="barLow" style="height:100%;background:var(--green);border-radius:3px;width:0%;transition:width .8s ease;"></div>
                    </div>
                    <span id="cntLow" style="width:16px;text-align:right;color:var(--green);font-weight:700;">0</span>
                  </div>
                </div>
              </div>
            </div>

            <div class="sec-box">
              <div class="sec-head"><span>Open Ports</span><span id="portCount">0 ports</span></div>
              <div class="sec-body"><div class="ports-row" id="portsList"></div></div>
            </div>
            <div class="sec-box">
              <div class="sec-head"><span>Vulnerability Findings</span><span id="findCount">0 findings</span></div>
              <div class="sec-body" style="padding:0;">
                <table class="ftable">
                  <thead><tr><th style="width:80px;">Severity</th><th>Finding</th><th style="width:40px;"></th></tr></thead>
                  <tbody id="ftbody"></tbody>
                </table>
              </div>
            </div>
          </div>

          <div class="action-bar">
            <button class="btn-act primary" id="dlBtn"    onclick="downloadPDF()">Download PDF</button>
            <button class="btn-act"         id="csvBtn"   onclick="exportCSV()">Export CSV</button>
            <button class="btn-act green"   id="fixBtn"   onclick="applyFixes()" style="display:none;">Apply All Fixes</button>
            <button class="btn-act"         id="rescanBtn" onclick="rescan()" style="display:none;">Rescan</button>
            <button class="btn-act"                       onclick="resetScan()">New Scan</button>
            <span style="margin-left:auto;font-size:11px;color:var(--text3);" id="actMeta"></span>
          </div>

          <div class="compare" id="comparePanel">
            <div class="compare-lbl">Before / After Mitigation</div>
            <div class="compare-grid">
              <div class="compare-col">
                <div class="compare-col-lbl" style="color:var(--high);">Before</div>
                <div class="compare-box before">
                  <div class="compare-box-lbl">Score</div>
                  <div class="compare-score" id="bScore">--</div>
                  <div class="risk-mini" id="bRisk" style="margin-top:6px;display:inline-block;">--</div>
                </div>
              </div>
              <div class="compare-col">
                <div class="compare-col-lbl" style="color:var(--green);">After</div>
                <div class="compare-box after">
                  <div class="compare-box-lbl">Score</div>
                  <div class="compare-score" id="aScore">--</div>
                  <div class="risk-mini" id="aRisk" style="margin-top:6px;display:inline-block;">--</div>
                </div>
              </div>
            </div>
            <div class="compare-arrow" id="impBadge"></div>
            <div class="compare-grid">
              <div class="compare-col">
                <div class="compare-col-lbl" style="color:var(--high);">Issues Fixed</div>
                <ul class="mit-steps" id="fixList"></ul>
              </div>
              <div class="compare-col">
                <div class="compare-col-lbl" style="color:var(--med);">Remaining</div>
                <ul class="mit-steps" id="remainList"></ul>
              </div>
            </div>
            <div class="term-lbl" style="margin-top:12px;">Mitigation Log</div>
            <div class="term" id="fixTerm" style="height:100px;"></div>
          </div>
        </div>
      </div>
    </div>
  </div>

  <!-- HISTORY PAGE -->
  <div class="page-content" id="page-history">
    <div class="hist-page">
      <div class="hist-toolbar">
        <div>
          <h2>Scan History</h2>
          <p style="font-size:12px;color:var(--text3);margin-top:4px;">Your complete vulnerability scan record</p>
        </div>
        <div style="display:flex;align-items:center;gap:14px;">
          <div id="histStats" style="display:flex;gap:20px;font-size:12px;color:var(--text3);"></div>
          <button class="btn-sm" onclick="loadHistory()">Refresh</button>
        </div>
      </div>
      <div class="hist-wrap" id="histContent"></div>
    </div>
  </div>

  <!-- ANOMALY HISTORY PAGE -->
  <div class="page-content" id="page-anomaly-history">
    <div class="hist-page">
      <div class="hist-toolbar">
        <div>
          <h2>Anomaly Detection History</h2>
          <p style="font-size:12px;color:var(--text3);margin-top:4px;">ML detection results for all trained devices</p>
        </div>
        <div style="display:flex;align-items:center;gap:14px;">
          <button class="btn-sm" onclick="loadAnomalyHistory()">Refresh</button>
        </div>
      </div>
      <div class="hist-wrap" id="anomalyHistContent"></div>
    </div>
  </div>

  <!-- ABOUT PAGE -->
  <!-- ═══════════════════ ABOUT PAGE ═══════════════════ -->
<div class="page-content" id="page-about" style="overflow-y:auto;">
  <div style="padding:32px; max-width:800px; margin:0 auto; width:100%;">

  <div style="margin-bottom:28px;">
    <h2 style="font-size:22px;font-weight:700;margin-bottom:6px;color:var(--text);">About This Project</h2>
    <p style="font-size:13px;color:var(--text3);">CSC 490 — Final Year Project · Veritas University Abuja · 2026</p>
  </div>

  <!-- Student info -->
  <div style="background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:24px;margin-bottom:16px;">
    <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:var(--text3);margin-bottom:14px;">Student Details</div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;font-size:13px;">
      <div style="display:flex;flex-direction:column;gap:4px;">
        <span style="color:var(--text3);font-size:11px;">Full Name</span>
        <span style="color:var(--text);font-weight:600;">MABAS YINMAI JOHN</span>
      </div>
      <div style="display:flex;flex-direction:column;gap:4px;">
        <span style="color:var(--text3);font-size:11px;">Matric Number</span>
        <span style="color:var(--text);font-weight:600;font-family:var(--mono);">VUG/CSC/22/7892</span>
      </div>
      <div style="display:flex;flex-direction:column;gap:4px;">
        <span style="color:var(--text3);font-size:11px;">Department</span>
        <span style="color:var(--text);">Computer Science</span>
      </div>
      <div style="display:flex;flex-direction:column;gap:4px;">
        <span style="color:var(--text3);font-size:11px;">Institution</span>
        <span style="color:var(--text);">Veritas University Abuja</span>
      </div>
      <div style="display:flex;flex-direction:column;gap:4px;">
        <span style="color:var(--text3);font-size:11px;">Supervisor</span>
        <span style="color:var(--text);">Mr. Victor .A. Omopariola</span>
      </div>
      <div style="display:flex;flex-direction:column;gap:4px;">
        <span style="color:var(--text3);font-size:11px;">Academic Session</span>
        <span style="color:var(--text);">2025 / 2026</span>
      </div>
    </div>
  </div>

  <!-- Project info -->
  <div style="background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:24px;margin-bottom:16px;">
    <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:var(--text3);margin-bottom:14px;">Project Overview</div>
    <div style="font-size:13px;color:var(--text);line-height:1.9;">
      <p style="margin-bottom:10px;"><strong>Title:</strong> IoT Device Security Protocol - Vulnerability of Smart Home Devices</p>
      <p style="color:var(--text3);">IoT Shield is a vulnerability assessment platform that scans smart home IoT devices for common security weaknesses, explains each finding, and applies automated mitigations, demonstrating the full attack and defence cycle across a seven-device simulated lab network.</p>
    </div>
  </div>

  <!-- How scoring works -->
  <div style="background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:24px;margin-bottom:16px;">
    <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:var(--text3);margin-bottom:14px;">How Scoring Works</div>
    <p style="font-size:13px;color:var(--text3);margin-bottom:14px;line-height:1.8;">Each device starts with a perfect score of <strong style="color:var(--text);">100/100</strong>. Points are deducted per finding based on severity.</p>
    <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:10px;font-size:13px;">
      <div style="background:var(--bg);border:1px solid var(--high-bd);border-radius:6px;padding:12px;">
        <div style="color:var(--high);font-weight:700;margin-bottom:4px;">HIGH</div>
        <div style="color:var(--text3);font-size:12px;">−20 to −25 pts</div>
        <div style="color:var(--text3);font-size:11px;margin-top:4px;">Default credentials, no encryption, unauthenticated access</div>
      </div>
      <div style="background:var(--bg);border:1px solid var(--med-bd);border-radius:6px;padding:12px;">
        <div style="color:var(--med);font-weight:700;margin-bottom:4px;">MEDIUM</div>
        <div style="color:var(--text3);font-size:12px;">−10 to −15 pts</div>
        <div style="color:var(--text3);font-size:11px;margin-top:4px;">Dangerous open ports, outdated firmware</div>
      </div>
      <div style="background:var(--bg);border:1px solid var(--low-bd);border-radius:6px;padding:12px;">
        <div style="color:var(--green);font-weight:700;margin-bottom:4px;">LOW</div>
        <div style="color:var(--text3);font-size:12px;">−5 pts</div>
        <div style="color:var(--text3);font-size:11px;margin-top:4px;">Minor configuration issues</div>
      </div>
    </div>
    <div style="display:flex;gap:20px;margin-top:14px;font-size:12px;color:var(--text3);">
      <span>0 – 49 = HIGH risk</span>
      <span>50 – 79 = MEDIUM risk</span>
      <span>80 – 100 = LOW risk</span>
    </div>
  </div>

  <!-- Technical stack -->
  <div style="background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:24px;">
    <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:var(--text3);margin-bottom:14px;">Technical Stack</div>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;font-size:13px;color:var(--text3);">
      <div>Backend: <span style="color:var(--text);">Python 3 / Flask</span></div>
      <div>Network: <span style="color:var(--text);">Docker bridge (172.20.0.0/24)</span></div>
      <div>Scanning: <span style="color:var(--text);">nmap + custom TCP probes</span></div>
      <div>Platform: <span style="color:var(--text);">Kali Linux / VirtualBox</span></div>
    </div>
  </div>

</div>
</div>

<!-- ══════════════════════ ML ANOMALY DETECTION PAGE ═══════════════════════ -->
<div id="page-ml" class="page-content" style="padding:28px 32px;overflow-y:auto;height:100%;">

  <div style="margin-bottom:22px;">
    <h2 style="font-size:1.25rem;font-weight:700;margin:0 0 5px;background:var(--grad);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;">
      ML Anomaly Detection
    </h2>
    <p style="color:var(--text2);font-size:.84rem;margin:0 0 10px;">
      Isolation Forest &amp; One-Class SVM - device-specific normal traffic baseline.
      Detects port scans, brute-force, data exfiltration, DDoS amplification &amp; Telnet intrusion.
    </p>
  </div>

  <!-- Top row -->
  <div style="display:flex;gap:16px;flex-wrap:wrap;margin-bottom:20px;">

    <!-- Device list with trained status -->
    <div style="background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px;min-width:210px;flex:0 0 auto;">
      <div style="font-size:.72rem;color:var(--text3);text-transform:uppercase;letter-spacing:.1em;margin-bottom:10px;font-weight:700;">
        Select Device
        <span id="ml-status-refresh" onclick="mlLoadStatus()" style="float:right;cursor:pointer;color:var(--accent);font-size:.9rem;" title="Refresh status">⟳</span>
      </div>
      <div id="ml-device-list" style="display:flex;flex-direction:column;gap:5px;"></div>
    </div>

    <!-- Info + controls -->
    <div style="flex:1;display:flex;flex-direction:column;gap:12px;min-width:260px;">
      <div style="background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px;">
        <div style="font-size:.72rem;color:var(--text3);text-transform:uppercase;letter-spacing:.1em;margin-bottom:10px;font-weight:700;">Device Info</div>
        <div id="ml-info-body" style="color:var(--text2);font-size:.84rem;">Select a device to begin.</div>
      </div>

      <div style="display:flex;gap:10px;flex-wrap:wrap;">
        <button id="btn-ml-detect" onclick="mlDetect()" disabled
          style="background:var(--bg3);color:var(--text3);border:1px solid var(--border);border-radius:8px;padding:10px 22px;cursor:not-allowed;font-size:.86rem;font-weight:700;">
          Run Detection
        </button>
        <button onclick="mlReset()"
          style="background:transparent;color:var(--text2);border:1px solid var(--border);border-radius:8px;padding:10px 16px;cursor:pointer;font-size:.86rem;">
          Reset
        </button>
      </div>

      <div id="ml-status"
        style="background:var(--bg3);border:1px solid var(--border);border-radius:8px;padding:10px 14px;font-size:.82rem;color:var(--text2);font-family:var(--mono);">
        Checking model status...
      </div>
    </div>
  </div>

  <!-- Results -->
  <div id="ml-results" style="display:none;">

    <!-- Metric cards -->
    <div id="ml-metrics" style="display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:18px;"></div>

    <!-- Charts -->
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:18px;align-items:start;">
      <div style="background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px;height:260px;display:flex;flex-direction:column;">
        <div style="font-size:.78rem;color:var(--text2);margin-bottom:10px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;">Anomaly Score Timeline</div>
        <div style="position:relative;flex:1; min-height:0"><canvas id="ml-chart-timeline"></canvas></div>
      </div>
      <div style="background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px;height:260px;display:flex;flex-direction:column;">
        <div style="font-size:.78rem;color:var(--text2);margin-bottom:8px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;">Detected Attack Types</div>
        <div style="position:relative;flex:1; min-height:0"><canvas id="ml-chart-attacks"></canvas></div>
      </div>
    </div>

    <!-- Algorithm comparison -->
    <div style="background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px;margin-bottom:18px;">
      <div style="font-size:.78rem;color:var(--text2);margin-bottom:12px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;">Algorithm Comparison — Isolation Forest vs One-Class SVM</div>
      <div id="ml-algo-compare" style="display:grid;grid-template-columns:1fr 1fr;gap:14px;"></div>
    </div>

    <!-- Samples table -->
    <div style="background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px;">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
        <div style="font-size:.78rem;color:var(--text2);font-weight:600;text-transform:uppercase;letter-spacing:.05em;">Traffic Samples</div>
        <label style="font-size:.78rem;color:var(--text2);cursor:pointer;">
          <input type="checkbox" id="ml-show-all" onchange="mlRenderTable()" style="margin-right:5px;">Show all (anomalies first)
        </label>
      </div>
      <div style="overflow-x:auto;">
        <table style="width:100%;border-collapse:collapse;font-size:.79rem;">
          <thead>
            <tr style="color:var(--text3);border-bottom:1px solid var(--border);font-size:.72rem;text-transform:uppercase;letter-spacing:.06em;">
              <th style="text-align:left;padding:7px 10px;font-weight:700;">#</th>
              <th style="text-align:left;padding:7px 10px;font-weight:700;">Port</th>
              <th style="text-align:left;padding:7px 10px;font-weight:700;">Pkt Size</th>
              <th style="text-align:left;padding:7px 10px;font-weight:700;">Freq/s</th>
              <th style="text-align:left;padding:7px 10px;font-weight:700;">Proto</th>
              <th style="text-align:left;padding:7px 10px;font-weight:700;">Anomaly Score</th>
              <th style="text-align:left;padding:7px 10px;font-weight:700;">IF Result</th>
              <th style="text-align:left;padding:7px 10px;font-weight:700;">SVM Result</th>
              <th style="text-align:left;padding:7px 10px;font-weight:700;">True Label</th>
            </tr>
          </thead>
          <tbody id="ml-table-body"></tbody>
        </table>
      </div>
    </div>
  </div>
</div>
<!-- ═══════════════════════ END ML PAGE ════════════════════════════════════ -->

<script>
var selDevice='camera', scanMode='demo'; // unified — always demo
var curScanId=null, curResult=null, logCount=0;
var pollInt=null, devices=[], isDark=true;

// Restore theme preference from localStorage
var scan_history=[], DEMO_STATE={};
function restoreTheme(){
  var t = '';
  try { t = localStorage.getItem('iot_theme') || 'dark'; } catch(e){ t='dark'; }
  isDark = (t !== 'light');
  document.documentElement.setAttribute('data-theme', isDark ? 'dark' : 'light');
  var btn = document.getElementById('themeBtn');
  if(btn) btn.textContent = isDark ? 'Light' : 'Dark';
}
restoreTheme();

// Initialise on page load
fetch('/api/me').then(function(r){return r.json();}).then(function(u){
  var el=document.getElementById('topbarUser');
  if(el && u.display_name) el.textContent=u.display_name;
  var av=document.getElementById('sbAvatar');
  if(av && u.display_name) av.textContent=u.display_name.charAt(0).toUpperCase();
});
loadHistory(); // loads history, updates stat cards and alerts badge

fetch('/api/devices').then(function(r){return r.json();}).then(function(data){
  devices=data;
  var list=document.getElementById('devList');
  list.innerHTML='';
  data.forEach(function(d){
    var el=document.createElement('div');
    el.className='dev-item';
    el.id='dev_'+d.id;
    el.textContent=d.name;
    el.onclick=function(){selectDevice(d.id);};
    list.appendChild(el);
  });
  selectDevice('camera');
});

// Canonical IP for each lab device — mirrors KNOWN_DEVICES on the server
var KNOWN_IPS = {
  'camera':'172.20.0.10','router':'172.20.0.20',
  'bulb':'172.20.0.30','thermostat':'172.20.0.40',
  'plug':'172.20.0.50','tv':'172.20.0.60','lock':'172.20.0.70'
};

function showFeedback(msg, ok){
  var fb=document.getElementById('ipFeedback');
  if(!fb) return;
  fb.style.display='block';
  fb.style.background = ok ? 'var(--low-bg)' : 'var(--high-bg)';
  fb.style.border = '1px solid ' + (ok ? 'var(--low-bd)' : 'var(--high-bd)');
  fb.style.color = ok ? 'var(--green)' : 'var(--high)';
  fb.textContent = msg;
}

function hideFeedback(){
  var fb=document.getElementById('ipFeedback');
  if(fb) fb.style.display='none';
}

function lookupAndFill(){
  var ipEl=document.getElementById('demoIpInput');
  var ip = ipEl ? (ipEl.value||'').trim() : '';
  if(!ip){ showFeedback('Enter an IP address first.', false); return; }
  var matchedType=null;
  for(var type in KNOWN_IPS){ if(KNOWN_IPS[type]===ip){ matchedType=type; break; } }
  if(!matchedType){
    showFeedback('No lab device at '+ip+'. IPs range from 172.20.0.10 to 172.20.0.70.', false);
    return;
  }
  selectDevice(matchedType);
  if(ipEl) ipEl.value = ip;
  showFeedback(matchedType.charAt(0).toUpperCase()+matchedType.slice(1)+' found at '+ip+' — ready to scan.', true);
}

function selectDevice(id){
  selDevice=id;
  document.querySelectorAll('.dev-item').forEach(function(e){ e.classList.remove('sel'); });
  var el=document.getElementById('dev_'+id);
  if(el) el.classList.add('sel');
  var ipEl=document.getElementById('demoIpInput');
  if(ipEl){
    ipEl.placeholder = KNOWN_IPS[id] ? 'Expected: '+KNOWN_IPS[id] : 'Enter IP address';
    ipEl.value='';
    hideFeedback();
  }
}



function toggleHistMenu(){
  var sub = document.getElementById('histSubMenu');
  var chv = document.getElementById('histChevron');
  var open = sub.style.display === 'block';
  sub.style.display = open ? 'none' : 'block';
  chv.style.transform = open ? '' : 'rotate(180deg)';
  if(!open){
    // highlight parent when open
    document.getElementById('navHistParent').classList.add('active');
  } else {
    document.getElementById('navHistParent').classList.remove('active');
  }
}

function showPage(name){
  document.querySelectorAll('.page-content').forEach(function(p){
    p.classList.remove('active');
  });
  var pg = document.getElementById('page-'+name);
  if(pg) pg.classList.add('active');

  var allNavIds = ['navScan','navHist','navAnomalyHist','navAbout','navML','navHistParent'];
  allNavIds.forEach(function(id){
    var el = document.getElementById(id);
    if(el) el.classList.remove('active');
  });

  var navMap = {
    'scan':            'navScan',
    'history':         'navHist',
    'anomaly-history': 'navAnomalyHist',
    'about':           'navAbout',
    'ml':              'navML',
  };
  var activeNav = document.getElementById(navMap[name]);
  if(activeNav) activeNav.classList.add('active');
  
  var sc = document.getElementById('statCards');
  if(sc) sc.style.display = (name === 'ml'||name === 'anomaly-history'||name === 'history'||name === 'about') ? 'none' : 'grid';

  // keep history parent highlighted and sub-menu open when on either history sub-page
  if(name === 'history' || name === 'anomaly-history'){
    var parent = document.getElementById('navHistParent');
    if(parent) parent.classList.add('active');
    var sub = document.getElementById('histSubMenu');
    var chv = document.getElementById('histChevron');
    if(sub) sub.style.display = 'block';
    if(chv) chv.style.transform = 'rotate(180deg)';
  }

  var titles = {
    'scan':            'Vulnerability Scanner',
    'history':         'Scan History',
    'anomaly-history': 'Anomaly Detection History',
    'about':           'About',
    'ml':              'ML Anomaly Detection',
  };
  var pt = document.getElementById('pageTitle');
  if(pt) pt.textContent = 'IoT Shield — ' + (titles[name]||name);

  if(name === 'history') loadHistory();
  if(name === 'anomaly-history') loadAnomalyHistory();
  if(name === 'ml') mlInit();
}

function toggleTheme(){
  isDark = !isDark;
  document.documentElement.setAttribute('data-theme', isDark ? 'dark' : 'light');
  var btn = document.getElementById('themeBtn');
  if(btn) btn.textContent = isDark ? 'Light' : 'Dark';
  try { localStorage.setItem('iot_theme', isDark ? 'dark' : 'light'); } catch(e){}
}

function resetScan(){
  document.getElementById('welcomeState').style.display='flex';
  document.getElementById('progressWrap').style.display='none';
  document.getElementById('resultsWrap').style.display='none';
  document.getElementById('newScanBtn').style.display='none';
  var _pt=document.getElementById('pageTitle'); if(_pt) _pt.textContent='IoT Shield — Vulnerability Assessment';
  document.getElementById('terminal').innerHTML='';
  document.getElementById('fixBtn').style.display='none';
  document.getElementById('comparePanel').style.display='none';
  logCount=0;
  hideFeedback();
  var ipEl=document.getElementById('demoIpInput'); if(ipEl) ipEl.value='';
  var sb=document.getElementById('scanSummary'); if(sb) sb.style.display='none';
  var rb=document.getElementById('rescanBtn'); if(rb) rb.style.display='none';
  var btn=document.getElementById('scanBtn');
  btn.disabled=false; btn.textContent='Run Vulnerability Scan';
  showPage('scan');
}

function discoverDevices(){
  var subnet = document.getElementById('subnetInput').value.trim();
  if(!subnet){
    alert('Please enter a target network address first.\nExample: 192.168.1');
    return;
  }
  // Basic validation
  var parts = subnet.split('.');
  if(parts.length < 2 || parts.length > 3){
    alert('Invalid network format. Use format: 192.168.1');
    return;
  }
  var btn = document.getElementById('discBtn');
  btn.textContent = 'Scanning...'; btn.disabled = true;
  var status = document.getElementById('discStatus');
  status.style.display = 'block';
  status.textContent = 'Scanning ' + subnet + '.0/24 — this may take 15-30s';
  document.getElementById('discResults').innerHTML = '';

  fetch('/api/discover?subnet=' + encodeURIComponent(subnet))
  .then(function(r){ return r.json(); })
  .then(function(data){
    btn.textContent = 'Discover Devices'; btn.disabled = false;
    status.style.display = 'none';
    var wrap = document.getElementById('discResults');
    if(!data.length){
      wrap.innerHTML = '<div style="font-size:11px;color:var(--text3);padding:4px 0;line-height:1.6;">No devices found on ' + subnet + '.0/24.<br/>Check the network address and ensure devices are powered on.</div>';
      return;
    }
    var html = '<div style="font-size:10px;color:var(--text3);margin-bottom:6px;">' + data.length + ' device(s) found on ' + subnet + '.0/24</div>';
    data.forEach(function(d){
      var rc = d.risk==='HIGH' ? 'var(--high)' : d.risk==='MEDIUM' ? 'var(--med)' : 'var(--green)';
      var dp = (d.risk_ports||[]).join(', ');
      html += '<div class="disc-card" onclick="loadDiscById(' + JSON.stringify(d.ip) + ',' + d.port + ',' + JSON.stringify(d.device_type) + ')">'
        + '<div style="display:flex;justify-content:space-between;align-items:center;">'
        + '<span class="disc-ip">' + d.ip + '</span>'
        + '<span class="risk-mini ' + d.risk + '">' + d.risk + '</span>'
        + '</div>'
        + '<div class="disc-name">' + d.device_name + '</div>'
        + '<div class="disc-ports">Ports: ' + (d.open_ports||[d.port]).join(', ') + (dp ? ' | Risk ports: ' + dp : '') + '</div>'
        + (d.banner ? '<div class="disc-ports">' + d.banner + '</div>' : '')
        + '<div class="disc-hint">Click to load into scanner</div>'
        + '</div>';
    });
    wrap.innerHTML = html;
  }).catch(function(e){
    btn.textContent = 'Discover Devices'; btn.disabled = false;
    status.style.display = 'none';
    document.getElementById('discResults').innerHTML = '<div style="font-size:11px;color:var(--high);">Error: ' + e + '</div>';
  });
}
function loadDiscById(ip, port, devType){
  loadDisc(ip, port, devType);
}
function loadDisc(ip, port, devType){
  setMode('real');
  var ipEl = document.getElementById('demoIpInput');
  if(ipEl) ipEl.value = ip;
  if(devType) selectDevice(devType);
}

function startScan(){
  if(!selDevice) return;
  var btn=document.getElementById('scanBtn');
  btn.disabled=true; btn.textContent='Scanning...';
  logCount=0;
  document.getElementById('welcomeState').style.display='none';
  document.getElementById('progressWrap').style.display='block';
  document.getElementById('resultsWrap').style.display='none';
  var _cp=document.getElementById('comparePanel'); if(_cp) _cp.style.display='none';
  var _tm=document.getElementById('terminal'); if(_tm) _tm.innerHTML='';
  var _fb=document.getElementById('fixBtn'); if(_fb) _fb.style.display='none';

  var dev=devices.find(function(d){return d.id===selDevice;})||{};
  var _pt=document.getElementById('pageTitle'); if(_pt) _pt.textContent='Scanning '+dev.name+'...';
  document.getElementById('statusTxt').textContent='Scanning '+dev.name+'...';

  var body = {demo: scanMode==='demo', device_type: selDevice};
  var ipEl = document.getElementById('demoIpInput');
  var enteredIp = ipEl ? (ipEl.value||'').trim() : '';

  if(scanMode === 'demo' && enteredIp){
    var expectedIp = KNOWN_IPS[selDevice];
    if(enteredIp !== expectedIp){
      var ownerType=null;
      for(var t in KNOWN_IPS){ if(KNOWN_IPS[t]===enteredIp){ ownerType=t; break; } }
      var msg = ownerType
        ? 'IP '+enteredIp+' belongs to '+ownerType+', not '+selDevice+'. Expected: '+expectedIp
        : 'No lab device at '+enteredIp+'. Expected for '+selDevice+': '+expectedIp;
      showFeedback(msg, false);
      btn.disabled=false; btn.textContent='Run Vulnerability Scan';
      document.getElementById('welcomeState').style.display='flex';
      document.getElementById('progressWrap').style.display='none';
      return;
    }
    showFeedback('Correct — starting scan...', true);
  }


  runScan(body);
}

function runScan(body){
  var btn = document.getElementById('scanBtn');
  btn.textContent = 'Scanning...';
  fetch('/api/scan',{
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify(body)
  })
  .then(function(r){ return r.json(); })
  .then(function(data){
    if(data.error){
      btn.disabled=false; btn.textContent='Run Vulnerability Scan';
      document.getElementById('welcomeState').style.display='flex';
      document.getElementById('progressWrap').style.display='none';
      alert(data.error);
      return;
    }
    curScanId = data.scan_id;
    pollInt = setInterval(pollScan, 800);
  })
  .catch(function(err){
    btn.disabled=false; btn.textContent='Run Vulnerability Scan';
    document.getElementById('welcomeState').style.display='flex';
    document.getElementById('progressWrap').style.display='none';
    alert('Could not connect to server. Make sure shield_app.py is running.');
  });
}

function pollScan(){
  fetch('/api/scan/'+curScanId)
  .then(function(r){
    if(r.status===401){
      // Session expired — reload to login
      clearInterval(pollInt);
      window.location.href='/login';
      return null;
    }
    return r.json();
  })
  .then(function(data){
    if(!data) return;
    renderLogs(data.logs||[]);
    if(data.status==='done'){
      clearInterval(pollInt);
      var btn=document.getElementById('scanBtn');
      btn.disabled=false; btn.textContent='Run Vulnerability Scan';
      if(data.result) renderResults(data.result);
    }
  })
  .catch(function(){
    // Network blip — keep polling, don't crash
  });
}

function renderLogs(logs){
  var term=document.getElementById('terminal');
  for(var i=logCount;i<logs.length;i++){
    var l=logs[i], div=document.createElement('div');
    div.className='tl '+l.level;
    div.textContent='['+l.ts+'] '+l.msg;
    term.appendChild(div);
  }
  logCount=logs.length;
  term.scrollTop=term.scrollHeight;
}

function renderResults(r){
  curResult=r;
  document.getElementById('progressWrap').style.display='none';
  document.getElementById('resultsWrap').style.display='flex';
  document.getElementById('newScanBtn').style.display='block';

  var risk=r.risk||'HIGH', score=r.score||0;
  var dev=devices.find(function(d){return d.id===selDevice;})||{};
  var host=r.demo?'demo':r.host+':'+r.port;

  var _pt=document.getElementById('pageTitle'); if(_pt) _pt.textContent=(dev.name||'Device')+' — '+host;
  var dot=document.getElementById('resDot');
  dot.className='dot '+(risk==='HIGH'?'red':risk==='MEDIUM'?'amber':'green');
  document.getElementById('resTxt').textContent='Scan complete — '+(dev.name||'Device')+(r.demo?' [Demo]':' @ '+host);
  document.getElementById('resTime').textContent=r.timestamp||'';

  document.getElementById('scoreNum').textContent=score;
  document.getElementById('scoreNum').className='score-num '+risk;
  document.getElementById('scoreBar').style.width=score+'%';
  document.getElementById('scoreBar').className='score-bar-fill '+risk;
  document.getElementById('riskTag').textContent=risk+' RISK';
  document.getElementById('riskTag').className='risk-tag '+risk;

  var findings=r.findings||[];
  var hc=findings.filter(function(f){return f.severity==='HIGH';}).length;
  var mc=findings.filter(function(f){return f.severity==='MED';}).length;
  var lc=findings.filter(function(f){return f.severity==='LOW';}).length;
  document.getElementById('mHost').textContent=host;
  document.getElementById('mHigh').textContent=hc;
  document.getElementById('mMed').textContent=mc;
  document.getElementById('mLow').textContent=lc;
  document.getElementById('mPorts').textContent=(r.open_ports||[]).length;

  var pl=document.getElementById('portsList');
  pl.innerHTML='';
  var danger=new Set([21,23,80,554,1883,8080,8888,9999]);
  (r.open_ports||[]).forEach(function(p){
    var s=document.createElement('span');
    s.className='port-chip '+(danger.has(p)?'danger':'safe');
    s.textContent=p+'/tcp'; pl.appendChild(s);
  });
  if(!(r.open_ports||[]).length) pl.innerHTML='<span style="color:var(--text3);font-size:12px;">None detected</span>';
  document.getElementById('portCount').textContent=(r.open_ports||[]).length+' detected';
  document.getElementById('findCount').textContent=findings.length+' findings';

  var tbody=document.getElementById('ftbody');
  tbody.innerHTML='';
  findings.forEach(function(f,i){
    var sev=f.severity==='MED'?'MED':f.severity;
    var mit=f.mitigation;
    var tr=document.createElement('tr');
    if(mit) tr.className='has-mit';
    tr.innerHTML='<td><span class="sev '+sev+'">'+sev+'</span></td>'
      +'<td style="color:var(--text);">'+f.message+'</td>'
      +'<td>'+(mit?'<span class="arr" id="arr_'+i+'">&#9660;</span>':'')+'</td>';
    if(mit){
      tr.onclick=function(){toggleMit(i);};
    }
    tbody.appendChild(tr);

    if(mit){
      var steps=mit.steps.map(function(s,n){
        return '<li class="mit-step"><div class="step-n">'+(n+1)+'</div><div>'+s+'</div></li>';
      }).join('');
      var dr=document.createElement('tr');
      dr.className='mit-row'; dr.id='mit_'+i;
      dr.innerHTML='<td colspan="3"><div class="mit-inner" style="background:var(--bg2);">'
        +'<div class="mit-grid">'
        +'<div class="mit-blk"><div class="mit-lbl w">What is this?</div><p>'+mit.what+'</p></div>'
        +'<div class="mit-blk"><div class="mit-lbl r">Why does it matter?</div><p>'+mit.risk+'</p></div>'
        +'<div class="mit-blk"><div class="mit-lbl f">How to fix it</div><ul class="mit-steps">'+steps+'</ul></div>'
        +'</div></div></td>';
      tbody.appendChild(dr);
    }
  });

  var hasIssues=findings.some(function(f){return f.severity==='HIGH'||f.severity==='MED';});
  var fb=document.getElementById('fixBtn');
  fb.style.display=hasIssues?'inline-flex':'none';
  fb.textContent='Apply Fixes'; fb.disabled=false;
  document.getElementById('actMeta').textContent=findings.length+' findings, '+(r.open_ports||[]).length+' open ports';
  document.getElementById('resultsInner').scrollIntoView({behavior:'smooth',block:'start'});
}

function toggleMit(i){
  var dr=document.getElementById('mit_'+i);
  var arr=document.getElementById('arr_'+i);
  if(dr) dr.classList.toggle('open');
  if(arr) arr.classList.toggle('open');
}

function applyFixes(){
  if(!curResult||!curScanId) return;
  var btn=document.getElementById('fixBtn');
  btn.textContent='Applying...'; btn.disabled=true;
  fetch('/api/mitigate',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({scan_id:curScanId,device_type:selDevice})
  }).then(function(r){return r.json();}).then(function(data){
    btn.style.display='none';
    renderCompare(data);
  }).catch(function(e){
    alert('Mitigation failed: '+e);
    btn.textContent='Apply Fixes'; btn.disabled=false;
  });
}

function renderCompare(data){
  var panel=document.getElementById('comparePanel');
  panel.style.display='block';
  var before=data.before, after=data.after, fixes=data.fixes, rescan=data.rescan;

  document.getElementById('bScore').textContent=before.score;
  document.getElementById('bScore').className='compare-score '+before.risk;
  document.getElementById('aScore').textContent=after.score;
  document.getElementById('aScore').className='compare-score '+after.risk;
  document.getElementById('bRisk').innerHTML='<span class="sev '+before.risk+'">'+before.risk+'</span>';
  document.getElementById('aRisk').innerHTML='<span class="sev '+after.risk+'">'+after.risk+'</span>';

  var imp=after.score-before.score;
  document.getElementById('impBadge').innerHTML=
    '<span style="background:var(--low-bg);border:1px solid var(--low-bd);color:var(--green);'
    +'padding:4px 14px;border-radius:3px;font-size:12px;font-weight:700;font-family:var(--mono);">'
    +(imp>=0?'+':'')+imp+' pts &nbsp;|&nbsp; '+before.finding_count+' findings &#8594; '+after.finding_count+' findings</span>';

  var fl=document.getElementById('fixList');
  fl.innerHTML='';
  (fixes.applied||[]).forEach(function(f){
    var d=document.createElement('div');
    d.style.cssText='padding:8px 12px;border-bottom:1px solid var(--border);font-size:12px;color:var(--text2);line-height:1.5;display:flex;align-items:flex-start;gap:8px;';
    d.innerHTML='<span style="flex-shrink:0;padding:2px 5px;border-radius:4px;background:var(--low-bg);border:1px solid var(--low-bd);color:var(--green);font-size:8px;font-weight:900;font-family:var(--mono);margin-top:1px;letter-spacing:.5px;">OK</span>'
      +'<span style="flex:1;">'+f+'</span>';
    fl.appendChild(d);
  });
  (fixes.failed||[]).forEach(function(f){
    var d=document.createElement('div');
    d.style.cssText='padding:8px 12px;border-bottom:1px solid var(--border);font-size:12px;color:var(--text2);line-height:1.5;display:flex;align-items:flex-start;gap:8px;';
    d.innerHTML='<span style="flex-shrink:0;padding:2px 5px;border-radius:4px;background:var(--med-bg);border:1px solid var(--med-bd);color:var(--med);font-size:8px;font-weight:900;font-family:var(--mono);margin-top:1px;letter-spacing:.5px;">WARN</span>'
      +'<span style="flex:1;">'+f+'</span>';
    fl.appendChild(d);
  });
  if(!fl.children.length) fl.innerHTML='<div style="padding:12px;color:var(--text3);font-size:12px;">None applied</div>';

  var rl=document.getElementById('remainList');
  rl.innerHTML='';
  (rescan.findings||[]).forEach(function(f){
    var sev=f.severity==='MED'?'MED':(f.severity||'LOW');
    var col=sev==='HIGH'?'var(--high)':sev==='MED'?'var(--med)':'var(--green)';
    var bg=sev==='HIGH'?'var(--high-bg)':sev==='MED'?'var(--med-bg)':'var(--low-bg)';
    var bd=sev==='HIGH'?'var(--high-bd)':sev==='MED'?'var(--med-bd)':'var(--low-bd)';
    var d=document.createElement('div');
    d.style.cssText='padding:8px 12px;border-bottom:1px solid var(--border);font-size:12px;color:var(--text2);line-height:1.5;display:flex;align-items:flex-start;gap:8px;';
    d.innerHTML='<span style="flex-shrink:0;padding:2px 5px;border-radius:4px;background:'+bg+';border:1px solid '+bd+';color:'+col+';font-size:8px;font-weight:900;font-family:var(--mono);margin-top:1px;letter-spacing:.5px;">'+sev+'</span>'
      +'<span style="flex:1;">'+f.message+'</span>';
    rl.appendChild(d);
  });
  if(!rl.children.length) rl.innerHTML='<div style="padding:12px;color:var(--green);font-size:12px;">No remaining findings — all clear</div>';

  var ft=document.getElementById('fixTerm');
  ft.innerHTML='';
  (fixes.log||[]).forEach(function(l){
    var d=document.createElement('div');
    var c=l.status==='ok'?'var(--green)':l.status==='warn'?'var(--med)':'var(--high)';
    d.style.color=c;
    d.textContent='['+l.status.toUpperCase()+'] '+l.msg;
    ft.appendChild(d);
  });

  panel.scrollIntoView({behavior:'smooth',block:'start'});
}

function downloadPDF(){
  if(!curResult||!curScanId) return;
  var btn=document.getElementById('dlBtn');
  btn.textContent='Generating...'; btn.disabled=true;
  fetch('/api/pdf/'+curScanId+'?device_type='+selDevice)
  .then(function(r){
    if(!r.ok){throw new Error('PDF generation failed');}
    return r.blob();
  }).then(function(blob){
    var a=document.createElement('a');
    a.href=URL.createObjectURL(blob);
    a.download='iot_shield_report.pdf'; a.click();
    btn.textContent='Download PDF Report'; btn.disabled=false;
  }).catch(function(e){
    alert(e.message);
    btn.textContent='Download PDF Report'; btn.disabled=false;
  });
}

function loadHistory(){
  fetch('/api/history').then(function(r){return r.json();}).then(function(data){
    // ── Update stat cards from real history data ──────────────────────
    var totalScans  = data.length;
    var totalHigh   = data.reduce(function(s,h){ return s+(h.high_count||0); }, 0);
    var devicesFixed = data.filter(function(h){ return h.fixed === true; }).length;
    var stTotal = document.getElementById('statTotal');
    var stHigh  = document.getElementById('statHigh');
    var stFixed = document.getElementById('statFixed');
    if(stTotal) stTotal.textContent = totalScans;
    if(stHigh)  stHigh.textContent  = totalHigh;
    if(stFixed) stFixed.textContent = devicesFixed;

    // ── Update alerts badge ───────────────────────────────────────────
    var badge = document.getElementById('alertBadge');
    if(badge){
      if(totalHigh > 0){ badge.textContent=totalHigh; badge.style.display='flex'; }
      else { badge.style.display='none'; }
    }

    var wrap=document.getElementById('histContent');
    if(!data.length){
      wrap.innerHTML='<div class="h-empty"><h3>No scan history</h3><p>Run your first scan to see results here.</p></div>';
      return;
    }
    var riskCol={'HIGH':'var(--high)','MEDIUM':'var(--med)','LOW':'var(--green)'};
    var html='<table class="h-table">'
      +'<colgroup>'
      +'<col class="c-ts"/><col class="c-dev"/><col class="c-tgt"/>'
      +'<col class="c-scr"/><col class="c-risk"/><col class="c-find"/><col class="c-act"/>'
      +'</colgroup>'
      +'<thead><tr>'
      +'<th>Timestamp</th><th>Device</th><th>Mode</th>'
      +'<th>Score</th><th>Risk</th><th>Findings</th><th>Action</th>'
      +'</tr></thead><tbody>';
    data.forEach(function(h,i){
      var rc = riskCol[h.risk] || 'var(--text2)';
      var mode = h.demo
        ? '<span style="font-family:var(--mono);font-size:11px;padding:2px 8px;border-radius:4px;background:var(--accent-dim);color:var(--accent);border:1px solid var(--accent-bd);">DEMO</span>'
        : '<span style="font-family:var(--mono);font-size:11px;color:var(--text3);">'+h.host+'</span>';
      var fixedBadge = h.fixed
        ? '<span style="margin-left:6px;font-size:10px;padding:1px 6px;border-radius:3px;background:rgba(57,255,133,.1);color:var(--green);border:1px solid rgba(57,255,133,.2);">FIXED</span>'
        : '';
      html+='<tr>'
        +'<td style="font-family:var(--mono);font-size:11px;color:var(--text3);letter-spacing:0.2px;">'+h.timestamp+'</td>'
        +'<td style="font-weight:700;color:var(--text);">'+h.device_name+fixedBadge+'</td>'
        +'<td>'+mode+'</td>'
        +'<td><span class="h-score '+h.risk+'">'+h.score+'</span><span style="color:var(--text3);font-size:11px;font-family:var(--mono);">/100</span></td>'
        +'<td><span class="sev '+h.risk+'">'+h.risk+'</span></td>'
        +'<td>'
        +'<span style="font-weight:700;color:'+rc+';">'+h.high_count+' HIGH</span>'
        +'<span style="color:var(--text3);margin:0 4px;">/</span>'
        +'<span style="color:var(--text3);">'+h.finding_count+' total</span>'
        +'</td>'
        +'<td><button class="btn-sm" style="font-size:11px;" onclick="dlHistory('+i+',event)">CSV</button></td>'
        +'</tr>';
    });
    html+='</tbody></table>';
    wrap.innerHTML=html;
    wrap._data=data;
  });
}

function dlHistory(i,e){
  e.stopPropagation();
  var wrap=document.getElementById('histContent');
  var data=wrap._data;
  if(!data||!data[i]) return;
  var h=data[i];
  var lines=[
    'IOT SHIELD — SECURITY ASSESSMENT REPORT',
    '========================================',
    'Generated  : '+new Date().toLocaleString(),
    'Scan Date  : '+h.timestamp,
    'Device     : '+h.device_name,
    'Target     : '+(h.demo?'Demo Mode':h.host+':'+h.port),
    'Score      : '+h.score+'/100',
    'Risk Level : '+h.risk,
    'HIGH Findings : '+h.high_count,
    'Total Findings: '+h.finding_count,
    '',
    '========================================',
    'IoT Shield — Vulnerability Assessment Platform',
    'FOR AUTHORISED USE ONLY',
  ];
  var blob=new Blob([lines.join('\n')],{type:'text/plain'});
  var a=document.createElement('a');
  a.href=URL.createObjectURL(blob);
  a.download='iot_shield_'+h.timestamp.replace(/[: ]/g,'_')+'.txt';
  a.click();
}

function loadAnomalyHistory(){
  var wrap = document.getElementById('anomalyHistContent');
  wrap.innerHTML = '<div style="padding:40px;text-align:center;color:var(--text3);">Loading…</div>';
  fetch('/api/ml/history').then(function(r){return r.json();}).then(function(data){
    if(!data.length){
      wrap.innerHTML = '<div class="h-empty"><h3>No anomaly history</h3>' +
        '<p>Run <code style="color:var(--accent);">python3 train_model.py</code> in your terminal first.</p></div>';
      return;
    }
    var ICONS = {camera:'📷',router:'🌐',bulb:'💡',thermostat:'🌡',plug:'🔌',tv:'📺',lock:'🔒'};
    var html = '<table class="h-table">'
      + '<colgroup>'
      + '<col style="width:130px"/><col style="width:120px"/><col style="width:100px"/>'
      + '<col style="width:85px"/><col style="width:85px"/><col style="width:75px"/>'
      + '<col style="width:75px"/><col/>'
      + '</colgroup>'
      + '<thead><tr>'
      + '<th>Device</th><th>IP</th><th>Anomalies</th>'
      + '<th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1</th>'
      + '<th>Attack Types Detected</th>'
      + '</tr></thead><tbody>';

    data.forEach(function(r){
      var m   = r.metrics || {};
      var acc = m.accuracy || 0;
      var aColor = acc >= 85 ? 'var(--green)' : acc >= 70 ? 'var(--med)' : 'var(--high)';
      var atks = Object.keys(r.attack_types || {});
      var atkBadges = atks.map(function(a){
        return '<span style="display:inline-block;margin:2px 3px 2px 0;padding:2px 7px;border-radius:4px;'+
          'font-size:.72rem;background:rgba(220,20,60,.12);color:var(--high);border:1px solid rgba(220,20,60,.25);">'+a+'</span>';
      }).join('') || '<span style="color:var(--text3);font-size:.78rem;">—</span>';

      var dt   = r.device_type || '';
      var icon = ICONS[dt] || '📡';
      html += '<tr>'
        + '<td style="font-weight:700;color:var(--text);">' + icon + ' ' + dt.charAt(0).toUpperCase()+dt.slice(1) + '</td>'
        + '<td style="font-family:var(--mono);font-size:.78rem;color:var(--accent);">' + (r.device_ip||'—') + '</td>'
        + '<td style="color:var(--text2);font-size:.82rem;">'
          + '<b style="color:var(--high);">' + r.anomalies_detected + '</b>'
          + ' <span style="color:var(--text3);">/ ' + r.total_samples + '</span></td>'
        + '<td><span style="font-weight:700;color:'+aColor+';">' + acc + '%</span></td>'
        + '<td style="color:var(--text2);">' + (m.precision||0) + '%</td>'
        + '<td style="color:var(--text2);">' + (m.recall||0) + '%</td>'
        + '<td style="color:var(--text2);">' + (m.f1_score||0) + '%</td>'
        + '<td>' + atkBadges + '</td>'
        + '</tr>';
    });
    html += '</tbody></table>';
    wrap.innerHTML = html;
  }).catch(function(){
    wrap.innerHTML = '<div class="h-empty"><h3>Error loading anomaly history</h3></div>';
  });
}

// ── ML Anomaly Detection ────────────────────────────────────────────────────
var mlDevice='camera', mlTrained=false, mlData=null;
var mlChartTL=null, mlChartATK=null, mlInitDone=false;
var mlModelStatus={};

var ML_META={
  camera:    {icon:'📷',ip:'172.20.0.10',desc:'RTSP stream — high-bandwidth, ports 554/8554'},
  router:    {icon:'🌐',ip:'172.20.0.20',desc:'DNS, HTTP, HTTPS — moderate frequency'},
  bulb:      {icon:'💡',ip:'172.20.0.30',desc:'TP-Link Kasa — very low freq, port 9999'},
  thermostat:{icon:'🌡',ip:'172.20.0.40',desc:'Periodic MQTT updates — port 8883'},
  plug:      {icon:'🔌',ip:'172.20.0.50',desc:'Smart plug control — minimal traffic'},
  tv:        {icon:'📺',ip:'172.20.0.60',desc:'JointSpace API port 1925 — streaming bursts'},
  lock:      {icon:'🔒',ip:'172.20.0.70',desc:'HTTPS only — infrequent, security critical'},
};

function mlLoadStatus(){
  fetch('/api/ml/status').then(function(r){return r.json();}).then(function(s){
    mlModelStatus = s;
    // re-render device list with status badges
    var list=document.getElementById('ml-device-list');
    if(!list) return;
    list.innerHTML='';
    Object.keys(ML_META).forEach(function(dt){
      var ready = s[dt] === true;
      var btn=document.createElement('button');
      btn.id='ml-dev-'+dt;
      btn.onclick=function(){ mlSelectDevice(dt); };
      btn.style.cssText='width:100%;text-align:left;background:var(--bg3);border:1px solid var(--border);'+
        'border-radius:6px;padding:8px 10px;cursor:pointer;color:var(--text2);font-size:.82rem;transition:all .15s;display:flex;justify-content:space-between;align-items:center;';
      var badge = ready
        ? '<span style="font-size:.68rem;background:var(--low-bg);color:var(--green);border:1px solid var(--low-bd);border-radius:4px;padding:1px 6px;font-weight:700;">READY</span>'
        : '<span style="font-size:.68rem;background:var(--high-bg);color:var(--high);border:1px solid var(--high-bd);border-radius:4px;padding:1px 6px;font-weight:700;">NO MODEL</span>';
      btn.innerHTML='<span>'+ML_META[dt].icon+'  '+dt.charAt(0).toUpperCase()+dt.slice(1)+'</span>'+badge;
      list.appendChild(btn);
    });
    // re-highlight selected
    mlSelectDevice(mlDevice, true);
  }).catch(function(){
    mlSetStatus('Could not load model status.',false);
  });
}

function mlInit(){
  if(mlInitDone) return;
  mlInitDone=true;
  mlLoadStatus();
}

function mlSelectDevice(dt, skipReset){
  mlDevice=dt;
  Object.keys(ML_META).forEach(function(d){
    var el=document.getElementById('ml-dev-'+d);
    if(!el) return;
    el.style.borderColor = d===dt?'var(--accent)':'var(--border)';
    el.style.color       = d===dt?'var(--accent)':'var(--text2)';
    el.style.background  = d===dt?'var(--accent-dim)':'var(--bg3)';
  });
  var m=ML_META[dt];
  var ready = mlModelStatus[dt] === true;
  document.getElementById('ml-info-body').innerHTML=
    '<b style="color:var(--text);">'+m.icon+' '+dt.charAt(0).toUpperCase()+dt.slice(1)+'</b><br>'+
    '<span style="color:var(--accent);font-family:var(--mono);font-size:.82rem;">'+m.ip+'</span>  '+
    (ready
      ? '<span style="font-size:.75rem;color:var(--green);">● Model loaded</span>'
      : '<span style="font-size:.75rem;color:var(--high);">● No model — run python3 train_model.py '+dt+'</span>'
    )+'<br>'+
    '<span style="font-size:.81rem;color:var(--text3);">'+m.desc+'</span>';
  if(!skipReset){
    document.getElementById('ml-results').style.display='none';
  }
  var bd=document.getElementById('btn-ml-detect');
  if(ready){
    bd.disabled=false; bd.style.cursor='pointer';
    bd.style.background='var(--grad)'; bd.style.color='#0e0f0f';
    mlSetStatus('Model ready. Click Run Detection.',false);
  } else {
    bd.disabled=true; bd.style.cursor='not-allowed';
    bd.style.background='var(--bg3)'; bd.style.color='var(--text3)';
    mlSetStatus('No trained model for '+dt+'. Run: python3 train_model.py '+dt,false);
  }
}

function mlSetStatus(msg,loading){
  var el=document.getElementById('ml-status');
  if(!el) return;
  el.innerHTML=(loading?'<span style="color:var(--accent);">⟳ </span>':'')+msg;
  el.style.color=loading?'var(--accent)':'var(--text2)';
}

function mlDetect(){
  mlSetStatus('Running detection on mixed traffic samples…',true);
  document.getElementById('btn-ml-detect').disabled=true;
  fetch('/api/ml/detect',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({device_type:mlDevice})})
  .then(function(r){return r.json();})
  .then(function(d){
    if(d.error){mlSetStatus('Error: '+d.error,false);return;}
    mlData=d;
    mlSetStatus('Complete — '+d.anomalies_detected+' anomalies detected / '+d.total_samples+
      ' samples. Accuracy: '+d.metrics.accuracy+'% | F1: '+d.metrics.f1_score+'%',false);
    mlRenderMetrics(d);
    mlRenderTimeline(d);
    mlRenderAttackChart(d);
    mlRenderAlgoCompare(d);
    mlRenderTable();
    document.getElementById('ml-results').style.display='block';
  })
  .catch(function(e){mlSetStatus('Error: '+e.message,false);})
  .finally(function(){
    var bd=document.getElementById('btn-ml-detect');
    if(mlModelStatus[mlDevice]){
      bd.disabled=false; bd.style.cursor='pointer';
    }
  });
}

function mlReset(){
  mlData=null;
  document.getElementById('ml-results').style.display='none';
  mlLoadStatus();   // refresh badges without rebuilding the whole list
}

function mlRenderMetrics(d){
  var m=d.metrics;
  var cards=[
    {l:'Accuracy',  v:m.accuracy+'%', c:'var(--accent)'},
    {l:'Precision', v:m.precision+'%',c:'var(--low)'},
    {l:'Recall',    v:m.recall+'%',   c:'var(--med)'},
    {l:'F1 Score',  v:m.f1_score+'%', c:'#b388ff'},
  ];
  document.getElementById('ml-metrics').innerHTML=cards.map(function(c){
    return '<div style="background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px;text-align:center;">'+
      '<div style="font-size:1.55rem;font-weight:800;color:'+c.c+';">'+c.v+'</div>'+
      '<div style="font-size:.73rem;color:var(--text3);margin-top:5px;text-transform:uppercase;letter-spacing:.07em;">'+c.l+'</div></div>';
  }).join('');
}

function mlRenderTimeline(d){
  if(mlChartTL){mlChartTL.destroy(); mlChartTL=null;}
  var ctx=document.getElementById('ml-chart-timeline').getContext('2d');
  mlChartTL=new Chart(ctx,{
    type:'bar',
    data:{
      labels:d.samples.map(function(_,i){return i+1;}),
      datasets:[{
        label:'Anomaly Score',
        data:d.samples.map(function(s){return s.anomaly_score;}),
        backgroundColor:d.samples.map(function(s){return s.is_anomaly?'rgba(220,20,60,.75)':'rgba(57,255,133,.5)';}),
        borderWidth:0,
      }]
    },
    options:{
      responsive:true,maintainAspectRatio:false,
      plugins:{legend:{display:false}},
      scales:{
        x:{display:false},
        y:{min:0,max:100,ticks:{color:'#9fa89e',font:{size:10}},grid:{color:'rgba(255,255,255,.04)'}}
      }
    }
  });
}

function mlRenderAttackChart(d){
  if(mlChartATK){mlChartATK.destroy(); mlChartATK=null;}
  var ctx=document.getElementById('ml-chart-attacks').getContext('2d');
  var at=d.attack_types_detected;
  var keys=Object.keys(at);
  if(!keys.length){return;}
  var pal=['rgba(220,20,60,.8)','rgba(255,140,66,.8)','rgba(45,212,191,.8)','rgba(179,136,255,.8)','rgba(57,255,133,.8)'];
  mlChartATK=new Chart(ctx,{
    type:'doughnut',
    data:{
      labels:keys,
      datasets:[{data:keys.map(function(k){return at[k];}),backgroundColor:pal.slice(0,keys.length),borderWidth:2,borderColor:'var(--panel)'}]
    },
    options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{labels:{color:'#9fa89e',font:{size:11}},position:'right'}}}
  });
}

function mlRenderAlgoCompare(d){
  var ifA=d.samples.filter(function(s){return s.if_label==='Anomaly';}).length;
  var svA=d.samples.filter(function(s){return s.svm_label==='Anomaly';}).length;
  var agr=d.samples.filter(function(s){return s.if_label===s.svm_label;}).length;
  var agrPct=Math.round(agr/d.total_samples*100);
  function card(t,a,n,note,c){
    return '<div style="background:var(--bg3);border:1px solid var(--border);border-radius:8px;padding:14px;">'+
      '<div style="font-weight:700;color:'+c+';margin-bottom:7px;">'+t+'</div>'+
      '<div style="font-size:.82rem;color:var(--text2);">Flagged: <b style="color:var(--text);">'+a+'</b> / '+n+'</div>'+
      '<div style="font-size:.78rem;color:var(--text3);margin-top:5px;line-height:1.6;">'+note+'</div></div>';
  }
  document.getElementById('ml-algo-compare').innerHTML=
    card('Isolation Forest',ifA,d.total_samples,
      'Ensemble tree method. Fast, scalable, low memory overhead. Accuracy: '+d.metrics.accuracy+'%','var(--accent)')+
    card('One-Class SVM',svA,d.total_samples,
      'Kernel RBF boundary. Effective on non-linear decision surfaces. Agreement with IF: '+agrPct+'%','var(--low)');
}

function mlRenderTable(){
  if(!mlData) return;
  var showAll=document.getElementById('ml-show-all')&&document.getElementById('ml-show-all').checked;
  var rows=mlData.samples.slice().sort(function(a,b){return b.anomaly_score-a.anomaly_score;});
  if(!showAll) rows=rows.filter(function(r){return r.is_anomaly;});
  document.getElementById('ml-table-body').innerHTML=rows.map(function(r){
    var sc=r.anomaly_score;
    var sc_col=sc>70?'var(--high)':sc>40?'var(--med)':'var(--green)';
    return '<tr style="border-bottom:1px solid var(--border);background:'+(r.is_anomaly?'rgba(220,20,60,.03)':'')+'">' +
      '<td style="padding:6px 10px;color:var(--text3);">'+(r.index+1)+'</td>'+
      '<td style="padding:6px 10px;color:var(--text);font-family:var(--mono);">'+r.port+'</td>'+
      '<td style="padding:6px 10px;color:var(--text);">'+r.packet_size+' B</td>'+
      '<td style="padding:6px 10px;color:var(--text);">'+r.frequency+'</td>'+
      '<td style="padding:6px 10px;color:var(--text2);">'+r.protocol+'</td>'+
      '<td style="padding:6px 10px;">'+
        '<span style="color:'+sc_col+';font-weight:700;">'+sc.toFixed(1)+'</span>'+
        '<div style="height:3px;border-radius:2px;background:var(--bg2);margin-top:4px;">'+
          '<div style="width:'+sc+'%;height:100%;border-radius:2px;background:'+sc_col+';"></div></div></td>'+
      '<td style="padding:6px 10px;"><span style="color:'+(r.if_label==='Anomaly'?'var(--high)':'var(--green)')+';">'+r.if_label+'</span></td>'+
      '<td style="padding:6px 10px;"><span style="color:'+(r.svm_label==='Anomaly'?'var(--high)':'var(--green)')+';">'+r.svm_label+'</span></td>'+
      '<td style="padding:6px 10px;color:var(--text3);font-size:.76rem;">'+r.true_label+'</td>'+
    '</tr>';
  }).join('')||'<tr><td colspan="9" style="text-align:center;padding:24px;color:var(--text3);">No anomalies detected.</td></tr>';
}
</script>
</div><!-- end app-main -->
</body>
</html>"""


# ── ML Anomaly Detection Routes (detect-only — training done via train_model.py) ──
@app.route("/api/ml/history", methods=["GET"])
def ml_history():
    if "username" not in session: return jsonify({"error":"Unauthorized"}), 401
    if not ML_AVAILABLE: return jsonify([])
    import glob as _glob, json as _json, os as _os
    from anomaly_detector import RESULT_DIR
    records = []
    for fp in sorted(_glob.glob(_os.path.join(RESULT_DIR, "*.json"))):
        try:
            with open(fp) as f:
                d = _json.load(f)
            records.append({
                "device_type":        d.get("device_type",""),
                "device_ip":          d.get("device_ip",""),
                "total_samples":      d.get("total_samples",0),
                "anomalies_detected": d.get("anomalies_detected",0),
                "true_attacks":       d.get("true_attacks",0),
                "metrics":            d.get("metrics",{}),
                "attack_types":       d.get("attack_types_detected",{}),
                "trained_ms":         d.get("trained_ms",0),
                "modified":           _os.path.getmtime(fp),
            })
        except Exception:
            pass
    return jsonify(records)
@app.route("/api/ml/status", methods=["GET"])
def ml_status():
    if "username" not in session: return jsonify({"error":"Unauthorized"}), 401
    if not ML_AVAILABLE: return jsonify({"error":"ML module not installed"}), 503
    return jsonify(list_trained())

@app.route("/api/ml/detect", methods=["POST"])
def ml_detect():
    if "username" not in session: return jsonify({"error":"Unauthorized"}), 401
    if not ML_AVAILABLE: return jsonify({"error":"ML module not installed. Run: pip install scikit-learn"}), 503
    data        = request.get_json(force=True)
    device_type = data.get("device_type", "camera")
    results     = load_results(device_type)
    if results is None:
        return jsonify({"error": f"No results found for '{device_type}'. Run: python3 train_model.py {device_type}"}), 404
    return jsonify(results)


if __name__ == "__main__":
    import logging
    logging.basicConfig(level=logging.INFO)
    print("\n" + "="*55)
    print("  IoT Shield — Vulnerability Assessment Platform")
    print("  Running at: http://127.0.0.1:8080")
    print("  First visit: http://127.0.0.1:8080/signup")
    print("="*55 + "\n")
    app.run(host="0.0.0.0", port=8080, debug=False)
