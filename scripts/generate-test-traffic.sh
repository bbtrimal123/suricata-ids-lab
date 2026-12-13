#!/usr/bin/env bash
# Run on the ATTACKER VM (Kali) against YOUR OWN lab target only.
# Usage: ./generate-test-traffic.sh 192.168.56.10
set -u
TARGET="${1:?usage: $0 <target-ip>}"
case "$TARGET" in
  192.168.56.*) ;;
  *) echo "Refusing: $TARGET is outside the lab range 192.168.56.0/24"; exit 1;;
esac
step() { echo; echo "=== $1"; sleep 2; }

step "1. ICMP ping (sid 1000001)";                 ping -c 3 "$TARGET"
step "2. SYN port scan (sid 1000002)";             nmap -sS -p 1-1000 "$TARGET"
step "3. SSH connection burst (sid 1000003)"
for i in $(seq 1 10); do ssh -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=no baduser@"$TARGET" true 2>/dev/null; done
step "4. Telnet attempt (sid 1000004)";            timeout 3 nc -zv "$TARGET" 23
step "5. Scanner user-agent (sid 1000010)";        curl -s -A "sqlmap/1.7" "http://$TARGET/" -o /dev/null
step "6. Directory traversal (sid 1000011)";       curl -s --path-as-is "http://$TARGET/files/../../etc/passwd" -o /dev/null
step "7. SQLi pattern (sid 1000012)";              curl -s "http://$TARGET/item?id=1%20UNION%20SELECT%20user,pass%20FROM%20users" -o /dev/null
step "8. curl user-agent, noisy rule (sid 1000013)"; curl -s "http://$TARGET/" -o /dev/null
step "9. DNS query to simulated C2 (sid 1000020)"; dig @"$TARGET" beacon.c2.lab.test +time=2 +tries=1
echo; echo "Done. Check /var/log/suricata/fast.log on the target."
