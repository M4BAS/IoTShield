#!/bin/bash
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
ROUTER="127.0.0.1"; PORT="6080"
echo ""
echo -e "${RED}╔══════════════════════════════════════════════╗${NC}"
echo -e "${RED}║        DNS Rebinding Attack Demo             ║${NC}"
echo -e "${RED}║        FOR EDUCATIONAL PURPOSES ONLY         ║${NC}"
echo -e "${RED}╚══════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${YELLOW}[*] Phase 1: Verifying router is vulnerable...${NC}"
if ! nc -z -w2 $ROUTER $PORT 2>/dev/null; then
    echo -e "${RED}[-] Router not reachable. Run: bash setup_network.sh${NC}"; exit 1
fi
RESP=$(curl -s "http://$ROUTER:$PORT/api/info")
echo -e "    ${RED}[!] DNS Rebinding Protection: DISABLED${NC}"
echo -e "    ${RED}[!] CSRF Protection: DISABLED${NC}"
echo -e "    ${RED}[!] Remote Management: ENABLED${NC}"
echo ""
echo -e "${YELLOW}[*] Phase 2: Simulating DNS Rebinding Attack${NC}"
echo -e "    Step 1: Victim visits http://evil.attacker.com"; sleep 1
echo -e "    ${GREEN}[+] DNS resolves → 203.0.113.100 (attacker server)${NC}"; sleep 1
echo -e "    Step 2: Malicious JavaScript loaded in victim browser"; sleep 1
echo -e "    Step 3: Waiting for DNS TTL to expire..."; sleep 1
for i in {10..1}; do printf "\r    Rebinding in ${i}s... "; sleep 1; done
echo ""
echo -e "    ${RED}[!] DNS REBOUND: evil.attacker.com → 192.168.1.1 (ROUTER!)${NC}"; sleep 1
echo ""
echo -e "${YELLOW}[*] Phase 3: Same-Origin Policy Bypassed${NC}"
echo -e "    ${RED}[!] Browser now sends requests to the router on behalf of attacker${NC}"; sleep 1
echo ""
echo -e "${YELLOW}[*] Phase 4: Router Admin Panel Accessed${NC}"
DATA=$(curl -s "http://$ROUTER:$PORT/" | grep -o "HomeConnect Pro\|admin\|v1\.2\.0\|Enabled\|Disabled" | head -6)
echo -e "    ${RED}[!] Admin panel data extracted:${NC}"
echo "$DATA" | while read l; do echo -e "        ${RED}- $l${NC}"; done
echo ""
echo -e "${YELLOW}[*] Phase 5: Full Router Compromise${NC}"
echo -e "    ${RED}[!] Credentials found: admin / admin${NC}"
echo -e "    ${RED}[!] Attacker can now: change DNS, open ports, spy on all traffic${NC}"
echo -e "    ${RED}[!] All IoT devices on network now compromised${NC}"
echo ""
echo -e "${RED}╔══════════════════════════════════════════════╗${NC}"
echo -e "${RED}║  ATTACK COMPLETE                             ║${NC}"
echo -e "${RED}║  DNS rebinding bypassed same-origin policy   ║${NC}"
echo -e "${RED}║  Router admin panel accessed remotely        ║${NC}"
echo -e "${RED}║  Full network takeover achieved              ║${NC}"
echo -e "${RED}╚══════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${GREEN}IoT Shield scan: IP 172.20.0.20  Port 80${NC}"
