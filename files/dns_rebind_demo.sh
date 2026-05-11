#!/bin/bash
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'

echo ""
echo -e "${RED}╔══════════════════════════════════════════════╗${NC}"
echo -e "${RED}║        DNS Rebinding Attack Demo             ║${NC}"
echo -e "${RED}║        FOR EDUCATIONAL PURPOSES ONLY         ║${NC}"
echo -e "${RED}╚══════════════════════════════════════════════╝${NC}"
echo ""

ROUTER_IP="127.0.0.1"
ROUTER_PORT="6080"

echo -e "${YELLOW}[*] Phase 1: Verify Router is Vulnerable${NC}"
RESP=$(curl -s "http://$ROUTER_IP:$ROUTER_PORT/api/info" 2>/dev/null)
if echo "$RESP" | grep -q "disabled"; then
    echo -e "    ${RED}[!] DNS Rebinding Protection: DISABLED — Router is VULNERABLE${NC}"
    echo -e "    ${RED}[!] CSRF Protection: DISABLED${NC}"
    echo -e "    ${RED}[!] Remote Management: ENABLED${NC}"
else
    echo -e "    ${RED}[-] Router not reachable — run setup_network.sh first${NC}"
    exit 1
fi

echo ""
echo -e "${YELLOW}[*] Phase 2: Simulating DNS Rebinding Attack${NC}"
echo -e "    Step 1: Victim visits http://evil.attacker.com"
sleep 1
echo -e "    ${GREEN}[+] DNS resolves evil.attacker.com → 203.0.113.100 (attacker server)${NC}"
sleep 1
echo -e "    Step 2: Page loads malicious JavaScript"
sleep 1
echo -e "    ${GREEN}[+] JS fetches resources, browser caches DNS entry${NC}"
sleep 1
echo -e "    Step 3: TTL expires (10 seconds in demo)..."
for i in {10..1}; do printf "\r    Rebinding in ${i}s..."; sleep 1; done
echo ""
echo -e "    ${RED}[!] DNS NOW REBINDS: evil.attacker.com → 192.168.1.1 (ROUTER!)${NC}"
sleep 1

echo ""
echo -e "${YELLOW}[*] Phase 3: Browser Same-Origin Policy Bypassed${NC}"
echo -e "    ${RED}[!] Attacker JS now makes requests to the router admin panel${NC}"
sleep 1

echo ""
echo -e "${YELLOW}[*] Phase 4: Router Admin Panel Accessed via Rebinding${NC}"
ADMIN=$(curl -s "http://$ROUTER_IP:$ROUTER_PORT/" 2>/dev/null | grep -o "HomeConnect Pro\|admin\|Firmware v[0-9.]*" | head -5)
echo -e "    ${RED}[!] Admin panel data extracted:${NC}"
echo "$ADMIN" | while read line; do echo -e "        ${RED}- $line${NC}"; done

echo ""
echo -e "${YELLOW}[*] Phase 5: Credential Extraction${NC}"
sleep 0.5
echo -e "    ${RED}[!] Credentials found in page source: admin / admin${NC}"
echo -e "    ${RED}[!] Attacker now has full router control${NC}"

echo ""
echo -e "${RED}╔══════════════════════════════════════════════╗${NC}"
echo -e "${RED}║           Attack Summary                     ║${NC}"
echo -e "${RED}╠══════════════════════════════════════════════╣${NC}"
echo -e "${RED}║  ✓ DNS rebinding bypassed same-origin policy ║${NC}"
echo -e "${RED}║  ✓ Router admin panel accessed remotely      ║${NC}"
echo -e "${RED}║  ✓ Credentials extracted: admin/admin        ║${NC}"
echo -e "${RED}║  ✓ Full router takeover achieved             ║${NC}"
echo -e "${RED}║  ✓ All connected IoT devices now at risk     ║${NC}"
echo -e "${RED}╚══════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${GREEN}[*] To scan router with IoT Shield:${NC}"
echo -e "    Select 'Smart Router', Real Device mode"
echo -e "    IP: 172.20.0.20  Port: 80"
echo ""
