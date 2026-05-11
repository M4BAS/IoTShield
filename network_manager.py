"""
IoT Network Manager
Launches and manages a simulated network of IoT devices.
Supports running devices in VULNERABLE or SECURE mode.
"""

import time
import sys
import os

# Make sure sibling packages are importable
sys.path.insert(0, os.path.dirname(__file__))

from devices.smart_bulb       import SmartBulb
from devices.smart_thermostat import SmartThermostat
from devices.smart_camera     import SmartCamera


class IoTNetwork:
    """Manages a collection of simulated IoT devices."""

    def __init__(self, secure: bool = False):
        self.secure  = secure
        self.devices = []
        mode = "SECURE" if secure else "VULNERABLE"
        print(f"\n{'='*55}")
        print(f"  IoT Security Simulator — {mode} MODE")
        print(f"{'='*55}")

    def add_default_devices(self):
        """Create a realistic home IoT setup."""
        self.devices = [
            SmartBulb(       "bulb-001",   port=9001, secure=self.secure),
            SmartThermostat( "therm-001",  port=9002, secure=self.secure),
            SmartCamera(     "cam-001",    port=9003, secure=self.secure),
            SmartBulb(       "bulb-002",   port=9004, secure=self.secure),   # bedroom bulb
        ]
        return self

    def start(self):
        """Start all devices."""
        for device in self.devices:
            device.start()
            time.sleep(0.1)   # slight stagger to avoid port conflicts
        print(f"\n✅  {len(self.devices)} devices online.\n")
        self._print_network_summary()
        return self

    def stop(self):
        """Stop all devices cleanly."""
        print("\nShutting down network...")
        for device in self.devices:
            device.stop()
        print("All devices stopped.")

    def _print_network_summary(self):
        print(f"{'─'*55}")
        print(f"  {'DEVICE':<20} {'PORT':<8} {'ENCRYPTION':<12} RISK")
        print(f"{'─'*55}")
        for d in self.devices:
            profile = d.get_security_profile()
            risk    = profile["risk_level"]
            icon    = "🔴" if risk == "HIGH" else "🟢"
            print(f"  {d.device_id:<20} {d.port:<8} {d.encryption:<12} {icon} {risk}")
        print(f"{'─'*55}\n")

    def get_security_report(self) -> list:
        """Return security profiles for all devices."""
        return [d.get_security_profile() for d in self.devices]


# Entry point: run a demo network (vulnerable by default)
# Pass secure flag for the hardened version

if __name__ == "__main__":
    secure_mode = "--secure" in sys.argv

    network = IoTNetwork(secure=secure_mode)
    network.add_default_devices()
    network.start()

    print("Network is running. Press Ctrl+C to stop.\n")
    print("You can now run the scanner in another terminal:")
    print("  python3 scanner/vulnerability_scanner.py\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        network.stop()
