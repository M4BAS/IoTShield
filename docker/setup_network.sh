#!/bin/bash
# ============================================================
# IoT Security Lab — 7-Device Network Setup
# ============================================================
# 172.20.0.10 — IP Camera       172.20.0.20 — Smart Router
# 172.20.0.30 — Smart Bulb      172.20.0.40 — Smart Thermostat
# 172.20.0.50 — Smart Plug      172.20.0.60 — Smart TV
# 172.20.0.70 — Smart Lock
# ============================================================

echo ""
echo "╔══════════════════════════════════════════════╗"
echo "║    IoT Security Lab — 7-Device Network       ║"
echo "╚══════════════════════════════════════════════╝"

echo "[*] Stopping any existing lab containers..."
docker stop iot-camera iot-router iot-bulb iot-thermostat \
            iot-plug iot-tv iot-lock 2>/dev/null
docker rm   iot-camera iot-router iot-bulb iot-thermostat \
            iot-plug iot-tv iot-lock 2>/dev/null
docker network rm iot-lab 2>/dev/null

echo "[*] Creating iot-lab network (172.20.0.0/24)..."
docker network create \
    --driver bridge \
    --subnet 172.20.0.0/24 \
    --gateway 172.20.0.1 \
    iot-lab

echo ""
echo "[*] Building images (this takes a minute on first run)..."
docker build -t iot-camera     ./camera/     -q && echo "  ✔ camera"
docker build -t iot-router     ./router/     -q && echo "  ✔ router"
docker build -t iot-bulb       ./bulb/       -q && echo "  ✔ bulb"
docker build -t iot-thermostat ./thermostat/ -q && echo "  ✔ thermostat"
docker build -t iot-plug       ./plug/       -q && echo "  ✔ plug"
docker build -t iot-tv         ./tv/         -q && echo "  ✔ tv"
docker build -t iot-lock       ./lock/       -q && echo "  ✔ lock"

echo ""
echo "[*] Starting containers with fixed IPs..."
docker run -d --name iot-camera     --network iot-lab --ip 172.20.0.10 \
    --hostname secureeye-cam     iot-camera     && echo "  ✔ IP Camera    → 172.20.0.10"
docker run -d --name iot-router     --network iot-lab --ip 172.20.0.20 \
    --hostname homeconnect-rtr   iot-router     && echo "  ✔ Router       → 172.20.0.20"
docker run -d --name iot-bulb       --network iot-lab --ip 172.20.0.30 \
    --hostname lumismart-bulb    iot-bulb       && echo "  ✔ Smart Bulb   → 172.20.0.30"
docker run -d --name iot-thermostat --network iot-lab --ip 172.20.0.40 \
    --hostname nestmate-therm    iot-thermostat && echo "  ✔ Thermostat   → 172.20.0.40"
docker run -d --name iot-plug       --network iot-lab --ip 172.20.0.50 \
    --hostname powersmart-plug   iot-plug       && echo "  ✔ Smart Plug   → 172.20.0.50"
docker run -d --name iot-tv         --network iot-lab --ip 172.20.0.60 \
    --hostname visionmax-tv      iot-tv         && echo "  ✔ Smart TV     → 172.20.0.60"
docker run -d --name iot-lock       --network iot-lab --ip 172.20.0.70 \
    --hostname securebolt-lock   iot-lock       && echo "  ✔ Smart Lock   → 172.20.0.70"

sleep 3

echo ""
echo "╔══════════════════════════════════════════════╗"
echo "║         Lab Network Ready — 7 Devices        ║"
echo "╠══════════════════════════════════════════════╣"
echo "║  📷 IP Camera        172.20.0.10  port 80   ║"
echo "║  📡 Smart Router     172.20.0.20  port 80   ║"
echo "║  💡 Smart Bulb       172.20.0.30  port 80   ║"
echo "║  🌡  Smart Thermostat 172.20.0.40  port 80  ║"
echo "║  🔌 Smart Plug       172.20.0.50  port 80   ║"
echo "║  📺 Smart TV         172.20.0.60  port 80   ║"
echo "║  🔒 Smart Lock       172.20.0.70  port 80   ║"
echo "║                                              ║"
echo "║  🛡  IoT Shield  →  http://127.0.0.1:8080   ║"
echo "╚══════════════════════════════════════════════╝"
echo ""
echo "[*] Container status:"
docker ps --filter "name=iot-" --format "  {{.Names}}\t{{.Status}}"
