"""
Smart Thermostat — simulates a Nest-style thermostat.
Exposes temperature control and schedule data.
In vulnerable mode, an attacker can read/modify temperature unauthenticated.
"""

from devices.base_device import BaseIoTDevice


class SmartThermostat(BaseIoTDevice):

    def __init__(self, device_id: str, host: str = "127.0.0.1",
                 port: int = 9002, secure: bool = False):
        super().__init__(device_id, "SmartThermostat", host, port, secure)
        self.state = {
            "power":        "on",
            "mode":         "heat",       # heat | cool | auto | off
            "target_temp":  22.0,         # Celsius
            "current_temp": 19.5,
            "humidity":     55,           # %
            "schedule": {
                "morning": {"time": "07:00", "temp": 21.0},
                "evening": {"time": "18:00", "temp": 22.0},
                "night":   {"time": "23:00", "temp": 18.0},
            },
            "location": "Main Hall",
        }

    def _execute_command(self, cmd: str) -> dict:
        cmd = cmd.lower().strip()

        if cmd.startswith("set_temp:"):
            try:
                temp = float(cmd.split(":")[1])
                if 10.0 <= temp <= 35.0:
                    self.state["target_temp"] = temp
                    return {"result": f"Target temperature set to {temp}°C", "state": self.state}
                return {"error": "Temperature out of range (10–35°C)"}
            except ValueError:
                return {"error": "Invalid temperature format"}

        if cmd.startswith("set_mode:"):
            mode = cmd.split(":")[1].strip()
            if mode in ("heat", "cool", "auto", "off"):
                self.state["mode"] = mode
                return {"result": f"Mode set to '{mode}'", "state": self.state}
            return {"error": "Invalid mode. Use: heat | cool | auto | off"}

        if cmd == "get_schedule":
            # Vulnerable: returns full schedule data without auth check in base class
            return {"schedule": self.state["schedule"]}

        if cmd.startswith("set_schedule:"):
            # e.g. set_schedule:morning:06:00:20.0
            try:
                _, period, time_val, temp = cmd.split(":")
                self.state["schedule"][period] = {"time": time_val, "temp": float(temp)}
                return {"result": f"Schedule updated for '{period}'", "schedule": self.state["schedule"]}
            except Exception:
                return {"error": "Format: set_schedule:<period>:<HH:MM>:<temp>"}

        return super()._execute_command(cmd)
