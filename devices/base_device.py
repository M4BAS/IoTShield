"""
Base IoT Device - Simulates a generic IoT device with configurable
security settings (secure or vulnerable).

Fixes applied:
  [1] Removed port+1 from open_ports — was clashing with adjacent devices
  [2] MD5 token replaced with secrets.token_hex(32) — cryptographically secure
  [3] Passwords now hashed with PBKDF2-SHA256 — no more plaintext storage
  [4] Token store is now a dict with 30-minute expiry — no more single/eternal tokens
  [5] _handle_client now reads until newline — no more 4096-byte truncation
  [6] Secure mode password logged at startup so it can actually be used for testing
"""

import socket
import threading
import json
import time
import logging
import hashlib
import os
import secrets

TOKEN_TTL_SECONDS = 1800   # 30 minutes

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)


def _hash_password(password: str, salt: bytes = None):
    """Hash a password with PBKDF2-SHA256. Returns (hash_hex, salt_hex)."""
    if salt is None:
        salt = os.urandom(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)
    return key.hex(), salt.hex()


def _verify_password(password: str, stored_hash: str, stored_salt: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2 hash."""
    salt = bytes.fromhex(stored_salt)
    key  = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)
    return key.hex() == stored_hash


class BaseIoTDevice:
    """
    Represents a generic IoT device that listens for TCP connections.
    Can be configured in VULNERABLE or SECURE mode to demonstrate
    real-world security differences.
    """

    # Raw default credentials — stored hashed at init, kept here only for vuln detection
    DEFAULT_CREDENTIALS = {
        "admin": "admin",
        "root":  "root",
        "user":  "1234",
    }

    def __init__(self, device_id: str, device_type: str, host: str = "127.0.0.1",
                 port: int = 9000, secure: bool = False):
        self.device_id         = device_id
        self.device_type       = device_type
        self.host              = host
        self.port              = port
        self.secure            = secure
        self.running           = False
        self.state             = {}
        self.logger            = logging.getLogger(f"{device_type}:{device_id}")
        self._firmware_version = "v1.0.0"

        # FIX [4]: token store — {token: expiry_timestamp}
        self._active_tokens: dict = {}

        if secure:
            # FIX [6]: generate a random secure password and log it so it's usable
            raw_password = secrets.token_urlsafe(16)
            h, s = _hash_password(raw_password)
            self.credentials       = {"admin": {"hash": h, "salt": s}}
            self.encryption        = "TLS"
            self.open_ports        = [port]
            self._firmware_version = "v2.4.1"
            self.logger.info(
                f"[SECURE] '{device_id}' started — admin password: {raw_password}"
            )
        else:
            # FIX [3]: hash the default credentials instead of storing them raw
            self.credentials = {}
            for username, raw_pw in self.DEFAULT_CREDENTIALS.items():
                h, s = _hash_password(raw_pw)
                self.credentials[username] = {"hash": h, "salt": s}
            self.encryption = "None"
            # FIX [1]: use fixed simulated dangerous ports — NOT port+1
            # port+1 was clashing with the next device's real listening port
            self.open_ports = [port, 23, 80]

        self._server_socket = None
        self._thread        = None

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def start(self):
        self._server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_socket.bind((self.host, self.port))
        self._server_socket.listen(5)
        self._server_socket.settimeout(1.0)
        self.running = True
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        mode = "SECURE" if self.secure else "VULNERABLE"
        self.logger.info(
            f"[{mode}] {self.device_type} '{self.device_id}' listening on {self.host}:{self.port}"
        )

    def stop(self):
        self.running = False
        if self._server_socket:
            self._server_socket.close()
        if self._thread:
            self._thread.join(timeout=3)
        self.logger.info(f"Device '{self.device_id}' stopped.")

    # ── Server loop ───────────────────────────────────────────────────────────

    def _serve(self):
        while self.running:
            try:
                conn, addr = self._server_socket.accept()
                t = threading.Thread(target=self._handle_client, args=(conn, addr), daemon=True)
                t.start()
            except socket.timeout:
                continue
            except OSError:
                break

    def _handle_client(self, conn: socket.socket, addr):
        """
        FIX [5]: Read in a loop until newline — replaces single recv(4096).
        Prevents JSON truncation on large payloads (long passwords, big commands).
        """
        self.logger.info(f"Connection from {addr}")
        try:
            raw = b""
            conn.settimeout(5.0)
            while b"\n" not in raw:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                raw += chunk

            data = raw.decode(errors="ignore").strip()
            if not data:
                return
            try:
                request = json.loads(data)
            except json.JSONDecodeError:
                self._send(conn, {"error": "Invalid JSON"})
                return
            response = self._process_request(request, addr)
            self._send(conn, response)
        except Exception as e:
            self.logger.warning(f"Error handling client {addr}: {e}")
        finally:
            conn.close()

    def _send(self, conn: socket.socket, payload: dict):
        conn.sendall((json.dumps(payload) + "\n").encode())

    # ── Request routing ───────────────────────────────────────────────────────

    def _process_request(self, request: dict, addr) -> dict:
        action = request.get("action", "")

        if action == "info":
            return self._info()

        if action == "auth":
            return self._authenticate(request.get("username"), request.get("password"))

        if action == "status":
            if not self.secure:
                return self._get_status()
            if self._valid_token(request.get("token")):
                return self._get_status()
            return {"error": "Unauthorized"}

        if action == "command":
            if not self.secure:
                return self._execute_command(request.get("cmd", ""))
            if self._valid_token(request.get("token")):
                return self._execute_command(request.get("cmd", ""))
            return {"error": "Unauthorized"}

        return {"error": f"Unknown action: {action}"}

    # ── Device info ───────────────────────────────────────────────────────────

    def _info(self) -> dict:
        return {
            "device_id":   self.device_id,
            "device_type": self.device_type,
            "encryption":  self.encryption,
            "open_ports":  self.open_ports,
            "firmware":    self._firmware_version,
            "secure_mode": self.secure,
        }

    # ── Authentication ────────────────────────────────────────────────────────

    def _authenticate(self, username: str, password: str) -> dict:
        """
        FIX [2]: Token now uses secrets.token_hex(32) — replaces broken MD5.
        FIX [3]: Password verified via PBKDF2 — no plaintext comparison.
        FIX [4]: Token stored with expiry — multiple sessions supported.
        """
        entry = self.credentials.get(username)
        if entry and _verify_password(password, entry["hash"], entry["salt"]):
            token  = secrets.token_hex(32)                    # FIX [2]
            expiry = time.time() + TOKEN_TTL_SECONDS
            self._active_tokens[token] = expiry               # FIX [4]
            self._purge_expired_tokens()
            self.logger.info(f"Successful auth for user '{username}'")
            return {"status": "ok", "token": token}
        self.logger.warning(f"Failed auth attempt for user '{username}'")
        return {"status": "fail", "error": "Invalid credentials"}

    def _valid_token(self, token: str) -> bool:
        """FIX [4]: Check token exists and has not expired."""
        if not token:
            return False
        expiry = self._active_tokens.get(token)
        if expiry is None:
            return False
        if time.time() > expiry:
            del self._active_tokens[token]
            return False
        return True

    def _purge_expired_tokens(self):
        """Remove all expired tokens from the store."""
        now     = time.time()
        expired = [t for t, exp in self._active_tokens.items() if now > exp]
        for t in expired:
            del self._active_tokens[t]

    # ── Status / Commands ─────────────────────────────────────────────────────

    def _get_status(self) -> dict:
        return {"device_id": self.device_id, "state": self.state}

    def _execute_command(self, cmd: str) -> dict:
        self.logger.info(f"Command received: {cmd}")

        if cmd.startswith("update_credentials:"):
            _, username, new_password = cmd.split(":", 2)
            # FIX [3]: hash the new password before storing
            h, s = _hash_password(new_password)
            self.credentials[username] = {"hash": h, "salt": s}
            return {"result": f"Credentials updated for '{username}'"}

        if cmd.startswith("close_port:"):
            port = int(cmd.split(":")[1])
            if port in self.open_ports:
                self.open_ports.remove(port)
            return {"result": f"Port {port} closed"}

        if cmd == "enable_tls":
            self.encryption = "TLS"
            return {"result": "TLS encryption enabled"}

        if cmd.startswith("update_firmware:"):
            version = cmd.split(":")[1]
            self._firmware_version = version
            return {"result": f"Firmware updated to {version}"}

        if cmd == "enforce_auth":
            self.secure = True
            return {"result": "Authentication enforcement enabled"}

        return {"result": f"Command '{cmd}' acknowledged by {self.device_id}"}

    # ── Security profile ──────────────────────────────────────────────────────

    def get_security_profile(self) -> dict:
        """
        FIX [3]: Default credential check re-hashes known defaults to compare —
        never stores or exposes raw passwords.
        """
        vulnerabilities = []

        for username, raw_default in self.DEFAULT_CREDENTIALS.items():
            entry = self.credentials.get(username)
            if entry and _verify_password(raw_default, entry["hash"], entry["salt"]):
                vulnerabilities.append(f"Default credentials in use for '{username}'")

        if self.encryption == "None":
            vulnerabilities.append("No transport encryption (plaintext)")

        if not self.secure:
            vulnerabilities.append("Unauthenticated status endpoint")

        dangerous = {23, 80, 554, 8080}
        exposed   = dangerous.intersection(set(self.open_ports))
        if exposed:
            vulnerabilities.append(f"Dangerous ports open: {sorted(exposed)}")

        if self._firmware_version == "v1.0.0":
            vulnerabilities.append("Outdated firmware (v1.0.0)")

        return {
            "device_id":       self.device_id,
            "device_type":     self.device_type,
            "secure":          self.secure,
            "vulnerabilities": vulnerabilities,
            "risk_level":      "HIGH" if vulnerabilities else "LOW",
        }
