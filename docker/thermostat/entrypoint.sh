#!/bin/bash
echo "[THERM] Starting NestMate Pro Thermostat T3..."
echo "[THERM] Model: NestMate Pro T3 | Firmware: v1.0.0 | VULNERABLE MODE"
python3 /thermostat/thermostat_server.py &
wait
