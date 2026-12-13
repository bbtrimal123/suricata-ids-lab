#!/usr/bin/env python3
"""Generate a synthetic, harmless PCAP that exercises every rule in rules/local.rules.

No real malware is used. The EICAR string is the industry-standard harmless AV test string.
Usage: python3 tests/make_test_pcap.py   ->  tests/lab_test.pcap
Requires: pip install scapy
"""
from scapy.all import Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, DNSRR, Raw, wrpcap

ATK, TGT, DNS_SRV = "192.168.56.20", "192.168.56.10", "192.168.56.1"
pkts, t = [], [1700000000.0]

def add(p):
    t[0] += 0.01
    p.time = t[0]
    pkts.append(Ether() / p if not p.haslayer(Ether) else p)

def tcp_session(sport, dport, req, resp, src=ATK, dst=TGT):
    s, c = 1000, 5000
    add(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="S", seq=s))
    add(IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="SA", seq=c, ack=s + 1))
    add(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="A", seq=s + 1, ack=c + 1))
    add(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="PA", seq=s + 1, ack=c + 1) / Raw(req))
    add(IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="A", seq=c + 1, ack=s + 1 + len(req)))
    add(IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="PA", seq=c + 1, ack=s + 1 + len(req)) / Raw(resp))
    add(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="A", seq=s + 1 + len(req), ack=c + 1 + len(resp)))
    add(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="FA", seq=s + 1 + len(req), ack=c + 1 + len(resp)))

def get(path, ua):
    return f"GET {path} HTTP/1.1\r\nHost: {TGT}\r\nUser-Agent: {ua}\r\nAccept: */*\r\n\r\n".encode()

OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/html\r\n\r\nok"

# 1. ICMP ping
add(IP(src=ATK, dst=TGT) / ICMP(type=8))
# 2. SYN scan: 40 ports in ~0.4s
for i, port in enumerate(range(1, 41)):
    add(IP(src=ATK, dst=TGT) / TCP(sport=40000 + i, dport=port, flags="S"))
# 3. SSH connection flood (8 SYNs to port 22)
for i in range(8):
    add(IP(src=ATK, dst=TGT) / TCP(sport=41000 + i, dport=22, flags="S"))
# 4. Telnet attempt
add(IP(src=ATK, dst=TGT) / TCP(sport=42000, dport=23, flags="S"))
# 5-8. Web attacks
tcp_session(43001, 80, get("/", "sqlmap/1.7"), OK)
tcp_session(43002, 80, get("/files/../../etc/passwd", "Mozilla/5.0"), OK)
tcp_session(43003, 80, get("/item?id=1%20UNION%20SELECT%20user,pass%20FROM%20users", "Mozilla/5.0"), OK)
tcp_session(43004, 80, get("/", "curl/8.5.0"), OK)
# 9. C2-style DNS query + response
add(IP(src=TGT, dst=DNS_SRV) / UDP(sport=50000, dport=53) / DNS(id=1, rd=1, qd=DNSQR(qname="beacon.c2.lab.test")))
add(IP(src=DNS_SRV, dst=TGT) / UDP(sport=53, dport=50000) / DNS(id=1, qr=1, rd=1, ra=1, qd=DNSQR(qname="beacon.c2.lab.test"), an=DNSRR(rrname="beacon.c2.lab.test", rdata="192.168.56.20")))
# 10. EICAR download (benign test string)
eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n" % len(eicar) + eicar
tcp_session(44001, 8080, get("/eicar.com", "Mozilla/5.0"), resp, src=TGT, dst="203.0.113.50")

wrpcap("tests/lab_test.pcap", pkts)
print(f"wrote tests/lab_test.pcap ({len(pkts)} packets)")
