#!/bin/bash
# ============================================================
# IoT Lab Network Setup
# Creates a Docker network simulating a home IoT LAN
# ============================================================

echo ""
echo "╔══════════════════════════════════════════╗"
echo "║     IoT Security Lab — Network Setup     ║"
echo "╚══════════════════════════════════════════╝"
echo ""

# Stop any existing containers
echo "[*] Stopping existing lab containers..."
docker stop iot-camera iot-router 2>/dev/null
docker rm   iot-camera iot-router 2>/dev/null

# Remove existing network
docker network rm iot-lab 2>/dev/null

# Create isolated IoT network
echo "[*] Creating IoT lab network (172.20.0.0/24)..."
docker network create \
    --driver bridge \
    --subnet 172.20.0.0/24 \
    --gateway 172.20.0.1 \
    iot-lab

echo ""
echo "[*] Building IP Camera image..."
docker build -t iot-camera ./camera/ -q

echo "[*] Building Router image..."
docker build -t iot-router ./router/ -q

echo ""
echo "[*] Starting IP Camera (172.20.0.10)..."
docker run -d \
    --name iot-camera \
    --network iot-lab \
    --ip 172.20.0.10 \
    --hostname secureeye-cam-001 \
    -p 5554:554 \
    -p 5080:80 \
    -p 5081:8080 \
    iot-camera

echo "[*] Starting Router (172.20.0.1)..."
docker run -d \
    --name iot-router \
    --network iot-lab \
    --ip 172.20.0.20 \
    --hostname homeconnect-router \
    -p 6080:80 \
    -p 6081:8080 \
    iot-router

sleep 3

echo ""
echo "╔══════════════════════════════════════════╗"
echo "║           Lab Network Ready!             ║"
echo "╠══════════════════════════════════════════╣"
echo "║                                          ║"
echo "║  📷 IP Camera                            ║"
echo "║     Container IP : 172.20.0.10           ║"
echo "║     Admin Panel  : http://localhost:5080 ║"
echo "║     RTSP Stream  : rtsp://localhost:5554 ║"
echo "║                                          ║"
echo "║  📡 Router                               ║"
echo "║     Container IP : 172.20.0.20           ║"
echo "║     Admin Panel  : http://localhost:6080 ║"
echo "║     DNS Panel    : http://localhost:6080/dns ║"
echo "║                                          ║"
echo "║  🔍 IoT Shield Scanner                   ║"
echo "║     python3 shield_app.py                ║"
echo "║     http://127.0.0.1:8080                ║"
echo "║                                          ║"
echo "╚══════════════════════════════════════════╝"
echo ""
echo "[*] Container status:"
docker ps --filter "name=iot-" --format "  {{.Names}}\t{{.Status}}\t{{.Ports}}"
