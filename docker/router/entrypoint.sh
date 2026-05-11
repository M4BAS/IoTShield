#!/bin/bash
echo "[ROUTER] Starting HomeConnect Pro Router..."
echo "[ROUTER] Model: HomeConnect Pro | Firmware: v1.2.0 | VULNERABLE MODE"
python3 /router/router_server.py &
wait
