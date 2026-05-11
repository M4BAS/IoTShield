#!/bin/bash
echo "[CAMERA] Starting SecureEye Pro 4K IP Camera..."
echo "[CAMERA] Model: SecureEye Pro 4K | Firmware: v1.0.0 | VULNERABLE MODE"

# Start IoT + RTSP server
python3 /camera/camera_server.py &

# Start HTTP admin panel
python3 /camera/admin_panel.py &

# Keep container running
wait
