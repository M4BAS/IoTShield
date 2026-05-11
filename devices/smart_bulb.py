"""
Smart Bulb Device — simulates a Philips Hue-style smart light.
Vulnerable mode: default credentials, unencrypted, open telnet port.
Secure mode:     strong auth, TLS flag, minimal open ports.
"""

import random
from devices.base_device import BaseIoTDevice


class SmartBulb(BaseIoTDevice):

    def __init__(self, device_id: str, host: str = "127.0.0.1",
                 port: int = 9001, secure: bool = False):
        super().__init__(device_id, "SmartBulb", host, port, secure)
        self.state = {
            "power":      "off",
            "brightness": 50,       # 0-100
            "color":      "#FFFFFF",
            "location":   "Living Room",
        }

    def _execute_command(self, cmd: str) -> dict:
        """Handle bulb-specific commands: on, off, brightness, color."""
        cmd = cmd.lower().strip()

        if cmd == "on":
            self.state["power"] = "on"
            return {"result": "Bulb turned ON", "state": self.state}

        if cmd == "off":
            self.state["power"] = "off"
            return {"result": "Bulb turned OFF", "state": self.state}

        if cmd.startswith("brightness:"):
            try:
                level = int(cmd.split(":")[1])
                if 0 <= level <= 100:
                    self.state["brightness"] = level
                    return {"result": f"Brightness set to {level}%", "state": self.state}
            except ValueError:
                pass
            return {"error": "Invalid brightness value (0-100)"}

        if cmd.startswith("color:"):
            color = cmd.split(":")[1].strip()
            self.state["color"] = color
            return {"result": f"Color set to {color}", "state": self.state}

        if cmd == "flicker":
            # Simulate a firmware bug that causes rapid state changes
            self.state["power"] = random.choice(["on", "off"])
            return {"result": "Flicker command executed (firmware bug!)", "state": self.state}

        return super()._execute_command(cmd)
