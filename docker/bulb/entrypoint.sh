#!/bin/bash
echo "[BULB] Starting LumiSmart Colour Bulb A19..."
echo "[BULB] Model: LumiSmart A19 | Firmware: v1.0.0 | VULNERABLE MODE"
python3 /bulb/bulb_server.py &
wait
