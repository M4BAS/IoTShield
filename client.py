"""
IoT Device Client — send commands to a running simulated device.
Use this to manually test your simulated devices.

Usage:
    python3 client.py <host> <port> <action> [args...]

Examples:
    python3 client.py 127.0.0.1 9001 info
    python3 client.py 127.0.0.1 9001 auth admin admin
    python3 client.py 127.0.0.1 9001 status
    python3 client.py 127.0.0.1 9001 command on
    python3 client.py 127.0.0.1 9002 command set_temp:25.0
    python3 client.py 127.0.0.1 9003 command get_motion_log
"""

import socket
import json
import sys


def send_request(host: str, port: int, payload: dict) -> dict:
    """Send a JSON request to an IoT device and return the response."""
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.sendall((json.dumps(payload) + "\n").encode())
        response = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
            if b"\n" in chunk:
                break
    return json.loads(response.decode().strip())


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        sys.exit(1)

    host   = sys.argv[1]
    port   = int(sys.argv[2])
    action = sys.argv[3]

    payload = {"action": action}

    if action == "auth" and len(sys.argv) >= 6:
        payload["username"] = sys.argv[4]
        payload["password"] = sys.argv[5]

    elif action in ("status", "command"):
        if "--token" in sys.argv:
            idx = sys.argv.index("--token")
            payload["token"] = sys.argv[idx + 1]
        if action == "command" and len(sys.argv) >= 5:
            payload["cmd"] = sys.argv[4]

    try:
        response = send_request(host, port, payload)
        print(json.dumps(response, indent=2))
    except ConnectionRefusedError:
        print(f"❌  Connection refused on {host}:{port}. Is the device running?")
    except Exception as e:
        print(f"❌  Error: {e}")


if __name__ == "__main__":
    main()
