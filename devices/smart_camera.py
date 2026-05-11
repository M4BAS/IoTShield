"""
Smart Security Camera — simulates an IP camera (e.g. Hikvision-style).
In vulnerable mode: default credentials, exposes RTSP stream info,
motion log readable without authentication.
"""

import time
import random
from devices.base_device import BaseIoTDevice


class SmartCamera(BaseIoTDevice):

    def __init__(self, device_id: str, host: str = "127.0.0.1",
                 port: int = 9003, secure: bool = False):
        super().__init__(device_id, "SmartCamera", host, port, secure)

        # Vulnerable camera exposes RTSP on extra ports
        if not secure:
            self.open_ports += [554, 8080]   # RTSP + HTTP admin panel

        self.state = {
            "power":          "on",
            "recording":      True,
            "resolution":     "1080p",
            "night_vision":   True,
            "stream_url":     f"rtsp://{host}:554/live" if not secure
                              else f"rtsps://{host}:322/live",
            "motion_alerts":  True,
            "location":       "Front Door",
        }

        # Simulated motion log — sensitive data!
        self._motion_log = [
            {"timestamp": "2024-03-01 08:12:34", "event": "Motion detected", "clip": "clip_001.mp4"},
            {"timestamp": "2024-03-01 14:45:01", "event": "Motion detected", "clip": "clip_002.mp4"},
            {"timestamp": "2024-03-02 02:33:19", "event": "Motion detected", "clip": "clip_003.mp4"},
        ]

    def _execute_command(self, cmd: str) -> dict:
        cmd = cmd.lower().strip()

        if cmd == "get_stream":
            # In vulnerable mode this is available without auth (handled by base class)
            return {
                "stream_url": self.state["stream_url"],
                "encrypted":  self.secure,
                "warning":    None if self.secure else "Stream is unencrypted!"
            }

        if cmd == "get_motion_log":
            # Critical: returns sensitive footage metadata
            return {
                "motion_log": self._motion_log,
                "warning":    None if self.secure else "Accessed without authentication!"
            }

        if cmd == "snapshot":
            # Simulate taking a snapshot
            fake_image = f"snapshot_{int(time.time())}.jpg"
            return {"result": f"Snapshot saved: {fake_image}", "size_kb": random.randint(200, 800)}

        if cmd == "start_recording":
            self.state["recording"] = True
            return {"result": "Recording started", "state": self.state}

        if cmd == "stop_recording":
            self.state["recording"] = False
            return {"result": "Recording stopped", "state": self.state}

        if cmd.startswith("set_resolution:"):
            res = cmd.split(":")[1].strip()
            if res in ("480p", "720p", "1080p", "4k"):
                self.state["resolution"] = res
                return {"result": f"Resolution set to {res}"}
            return {"error": "Invalid resolution. Use: 480p | 720p | 1080p | 4k"}

        return super()._execute_command(cmd)
