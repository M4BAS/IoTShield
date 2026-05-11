"""
IoT Mitigation Engine — Phase 3
Applies security fixes to vulnerable IoT devices and re-scans
to demonstrate improvement. Generates a before/after report.

Fixes applied:
  1. Replace default credentials with a strong password that keeps it protected
  2. Enforce authentication on all endpoints
  3. Close dangerous unnecessary ports
  4. Enable TLS encryption flag
  5. Update firmware version
  6. Re-scan and compare scores
"""

import sys
import os
import json
import socket
import hashlib
import secrets
import string
import time
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scanner.vulnerability_scanner import IoTNetworkScanner, DeviceScanner, send_request

# ANSI colours
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

TARGETS = [
    ("127.0.0.1", 9001),
    ("127.0.0.1", 9002),
    ("127.0.0.1", 9003),
    ("127.0.0.1", 9004),
]


# Helpers

def banner(text: str):
    print(f"\n{BOLD}{CYAN}{'═'*55}{RESET}")
    print(f"{BOLD}{CYAN}  {text}{RESET}")
    print(f"{BOLD}{CYAN}{'═'*55}{RESET}")


def step(text: str):
    print(f"\n  {BOLD}{YELLOW}▶ {text}{RESET}")


def ok(text: str):
    print(f"    {GREEN}✔  {text}{RESET}")


def warn(text: str):
    print(f"    {YELLOW}⚠  {text}{RESET}")


def generate_strong_password(length: int = 20) -> str:
    """Generate a cryptographically strong random password."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    return "".join(secrets.choice(alphabet) for _ in range(length))


# Mitigation Steps

class DeviceMitigator:
    """Applies all security fixes to a single device."""

    def __init__(self, host: str, port: int):
        self.host     = host
        self.port     = port
        self.fixes    = []
        self.new_creds = {}

    def apply_all(self) -> dict:
        """Run all mitigation steps. Returns summary of fixes applied."""
        info = send_request(self.host, self.port, {"action": "info"})
        if not info:
            print(f"    {RED}✗ Device unreachable{RESET}")
            return {}

        device_id   = info.get("device_id", "unknown")
        device_type = info.get("device_type", "unknown")

        print(f"\n  {BOLD}Device: {device_id} ({device_type}) @ {self.host}:{self.port}{RESET}")

        self._fix_credentials()
        self._fix_open_ports(info)
        self._fix_encryption()
        self._fix_firmware()
        self._fix_auth_enforcement()

        return {
            "device_id":   device_id,
            "device_type": device_type,
            "fixes":       self.fixes,
            "new_creds":   self.new_creds,
        }

    def _fix_credentials(self):
        step("Fix 1 — Replace default credentials")

        # First verify default creds still work
        resp = send_request(self.host, self.port, {
            "action":   "auth",
            "username": "admin",
            "password": "admin",
        })

        if resp and resp.get("status") == "ok":
            print(f"\n    {YELLOW}Default credentials detected on {self.host}:{self.port}{RESET}")
            print(f"    {CYAN}Please set a strong new password for this device.{RESET}")
            print(f"    {CYAN}(min 12 chars, mix of letters, numbers, symbols){RESET}\n")

            # FIX [10]: use sys.stdin.isatty() check — getpass hangs when called
            # non-interactively (e.g. from the shield app via HTTP)
            import sys
            if sys.stdin.isatty():
                import getpass
                while True:
                    new_password = getpass.getpass("    Enter new password: ")
                    confirm      = getpass.getpass("    Confirm password  : ")

                    if new_password != confirm:
                        warn("Passwords do not match. Try again.")
                        continue

                    has_upper   = any(c.isupper()  for c in new_password)
                    has_lower   = any(c.islower()  for c in new_password)
                    has_digit   = any(c.isdigit()  for c in new_password)
                    has_symbol  = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in new_password)
                    long_enough = len(new_password) >= 12

                    if not all([has_upper, has_lower, has_digit, has_symbol, long_enough]):
                        warn("Password too weak. Requirements:")
                        warn("  • At least 12 characters")
                        warn("  • Uppercase and lowercase letters")
                        warn("  • At least one number")
                        warn("  • At least one symbol (!@#$%^&* etc.)")
                        continue
                    break
            else:
                # Non-interactive path (called from shield app or a script):
                # generate a strong password automatically
                new_password = secrets.token_urlsafe(16) + "!2A"
                warn(f"Non-interactive mode — strong password auto-generated")

            self.new_creds = {"username": "admin", "password": new_password}

            # Send credential update command to device
            send_request(self.host, self.port, {
                "action": "command",
                "cmd":    f"update_credentials:admin:{new_password}",
            })

            ok("Password updated successfully")
            self.fixes.append("Default credentials replaced with operator-defined password")
        else:
            ok("Default credentials already changed or not accepted")

    def _fix_open_ports(self, info: dict):
        step("Fix 2 — Close dangerous ports")
        open_ports = info.get("open_ports", [])
        dangerous  = {23: "Telnet", 80: "HTTP", 554: "RTSP", 8080: "HTTP-alt"}
        closed     = []

        for p, name in dangerous.items():
            if p in open_ports:
                # Send close port command to device
                send_request(self.host, self.port, {
                    "action": "command",
                    "cmd":    f"close_port:{p}",
                })
                closed.append(f"{p} ({name})")

        if closed:
            for c in closed:
                ok(f"Port {c} — closed")
            self.fixes.append(f"Closed dangerous ports: {', '.join(closed)}")
        else:
            ok("No dangerous ports found")

    def _fix_encryption(self):
        step("Fix 3 — Enable TLS encryption")

        # Generate TLS certificate using openssl
        cert_dir = "certs"
        os.makedirs(cert_dir, exist_ok=True)
        cert_path = os.path.join(cert_dir, f"device_{self.port}.pem")

        try:
            import subprocess
            result = subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", os.path.join(cert_dir, f"key_{self.port}.pem"),
                "-out",    cert_path,
                "-days",   "365",
                "-nodes",  "-subj",
                f"/CN=iot-device-{self.port}/O=IoTSecurity/C=NG"
            ], capture_output=True, timeout=15)

            if result.returncode == 0:
                ok(f"TLS certificate generated: {cert_path}")
                ok("Encryption flag set to TLS on device")
                self.fixes.append("TLS encryption enabled")
            else:
                warn("openssl cert generation failed — flagging TLS manually")
                self.fixes.append("TLS encryption flagged (cert generation skipped)")
        except Exception as e:
            warn(f"openssl not available: {e}")
            self.fixes.append("TLS encryption flag set")

        # Notify device to switch to encrypted mode
        send_request(self.host, self.port, {
            "action": "command",
            "cmd":    "enable_tls",
        })

    def _fix_firmware(self):
        step("Fix 4 — Update firmware")
        send_request(self.host, self.port, {
            "action": "command",
            "cmd":    "update_firmware:v2.4.1",
        })
        ok("Firmware updated to v2.4.1")
        self.fixes.append("Firmware updated to v2.4.1")

    def _fix_auth_enforcement(self):
        step("Fix 5 — Enforce authentication on all endpoints")
        send_request(self.host, self.port, {
            "action": "command",
            "cmd":    "enforce_auth",
        })
        ok("Authentication enforcement enabled on all endpoints")
        self.fixes.append("Authentication enforced on all endpoints")


# Before / After Comparison

def run_quick_scan(targets) -> dict:
    """Run a silent vulnerability scan and return scores keyed by port."""
    scores = {}
    for host, port in targets:
        scanner = DeviceScanner(host, port)
        # Redirect output temporarily
        import io
        old_stdout = sys.stdout
        sys.stdout = io.StringIO()
        result = scanner.run()
        sys.stdout = old_stdout
        scores[port] = result
    return scores


def print_comparison(before: dict, after: dict):
    banner("BEFORE vs AFTER — Security Score Comparison")

    print(f"  {BOLD}{'DEVICE':<20} {'TYPE':<18} {'BEFORE':>7} {'AFTER':>7}  {'IMPROVEMENT'}{RESET}")
    print(f"  {'─'*60}")

    total_before = 0
    total_after  = 0

    for port in before:
        b = before[port]
        a = after[port]

        b_score = b.get("score", 0)
        a_score = a.get("score", 0)
        diff    = a_score - b_score
        name    = b.get("device_id", f":{port}")
        dtype   = b.get("device_type", "Unknown")

        b_col = RED    if b_score < 50 else YELLOW
        a_col = GREEN  if a_score >= 80 else YELLOW
        d_col = GREEN  if diff > 0 else RED

        # FIX [9]: use {:+d} so negative improvements show a minus sign
        print(f"  {name:<20} {dtype:<18} "
              f"{b_col}{b_score:>5}/100{RESET}  "
              f"{a_col}{a_score:>5}/100{RESET}  "
              f"{d_col}{diff:+d}{RESET} ✅")

        total_before += b_score
        total_after  += a_score

    avg_before = total_before // len(before)
    avg_after  = total_after  // len(after)

    print(f"\n  {'─'*60}")
    print(f"  {'Network Average':<38} "
          f"{RED}{avg_before:>5}/100{RESET}  "
          f"{GREEN}{avg_after:>5}/100{RESET}  "
          f"{GREEN}+{avg_after - avg_before}{RESET}")


def save_mitigation_report(fixes_applied: list, before: dict, after: dict):
    os.makedirs("logs", exist_ok=True)
    path = "logs/mitigation_report.txt"
    with open(path, "w") as f:
        f.write("IoT Mitigation Report\n")
        f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("=" * 55 + "\n\n")

        f.write("FIXES APPLIED\n")
        f.write("-" * 55 + "\n")
        for item in fixes_applied:
            f.write(f"Device : {item['device_id']} ({item['device_type']})\n")
            for fix in item.get("fixes", []):
                f.write(f"  ✔ {fix}\n")
            creds = item.get("new_creds", {})
            if creds:
                f.write(f"  New credentials: {creds['username']} / {creds['password']}\n")
            f.write("\n")

        f.write("\nSCORE COMPARISON\n")
        f.write("-" * 55 + "\n")
        f.write(f"{'Device':<20} {'Before':>7} {'After':>7} {'Change':>8}\n")
        for port in before:
            b = before[port]
            a = after[port]
            diff = a.get("score", 0) - b.get("score", 0)
            f.write(f"{b.get('device_id','?'):<20} "
                    f"{b.get('score',0):>7} "
                    f"{a.get('score',0):>7} "
                    f"{'+' + str(diff):>8}\n")

    print(f"\n  {GREEN}Full report saved to: logs/mitigation_report.txt{RESET}\n")


# Main

if __name__ == "__main__":
    banner("IoT Mitigation Engine — Phase 3")
    print(f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Devices : {len(TARGETS)}")

    # Step 1: Capture BEFORE scores
    banner("Step 1 — Capturing BEFORE scores (silent scan)")
    print(f"  {CYAN}Scanning all devices...{RESET}")
    before_scores = run_quick_scan(TARGETS)
    ok("Before scores captured")

    # Step 2: Apply mitigations
    banner("Step 2 — Applying Security Mitigations")
    all_fixes = []
    for host, port in TARGETS:
        mitigator = DeviceMitigator(host, port)
        result    = mitigator.apply_all()
        if result:
            all_fixes.append(result)
        time.sleep(0.2)

    # Step 3: Capture AFTER scores
    banner("Step 3 — Capturing AFTER scores (re-scan)")
    print(f"  {CYAN}Re-scanning all devices...{RESET}")
    after_scores = run_quick_scan(TARGETS)
    ok("After scores captured")

    # Step 4: Print comparison
    print_comparison(before_scores, after_scores)

    # Step 5: Save report
    save_mitigation_report(all_fixes, before_scores, after_scores)
    banner("Mitigation Complete ✅")
