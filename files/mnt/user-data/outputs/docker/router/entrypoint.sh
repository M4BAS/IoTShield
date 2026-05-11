#!/bin/bash
echo "[ROUTER] Starting HomeConnect Pro Router..."
echo "[ROUTER] Firmware: v1.2.0 | VULNERABLE MODE"
echo "[ROUTER] DNS Rebinding Protection: DISABLED"

python3 /router/router_server.py &
python3 /router/dns_rebind.py &

wait
