# Suricata IDS Lab: detection, investigation and tuning

A small, isolated home lab where I run Suricata as an IDS on an Ubuntu host, attack it from Kali, and investigate and tune the resulting alerts. It maps to MITRE ATT&CK and is built to practise the daily work of a SOC / security analyst: detect, triage, decide, tune, document.

## What it covers
| Skill | Where |
|---|---|
| Linux administration (netplan, services, logs) | docs/01-setup.md |
| IDS/IPS deployment and rule management (suricata-update, local rules) | docs/01-setup.md, rules/ |
| Writing custom Suricata rules (HTTP, DNS, TCP threshold, file data) | rules/local.rules |
| Packet analysis with Wireshark and tcpdump | docs/02-run-and-investigate.md |
| Alert triage and written investigations | results/ |
| False-positive tuning (suppress / threshold / narrow) | docs/03-tuning.md |
| Automated rule regression testing | tests/ |

## Detection coverage
| SID | Detection | ATT&CK |
|---|---|---|
| 1000001 | ICMP echo to home net | T1046 |
| 1000002 | TCP SYN port scan (20 SYNs / 10s) | T1046 |
| 1000003 | SSH connection burst (brute-force indicator) | T1110 |
| 1000004 | Telnet attempt | n/a (policy) |
| 1000010 | Scanner user-agent (sqlmap, nikto) | T1190 |
| 1000011 | Directory traversal (raw URI) | T1190 |
| 1000012 | SQL injection UNION SELECT | T1190 |
| 1000013 | curl user-agent (deliberately noisy, for tuning) | n/a |
| 1000020 | DNS query to simulated C2 domain | T1071.004 |
| 1000030 | EICAR test file over HTTP | n/a |

## Repo layout
```
rules/local.rules            custom detections
scripts/generate-test-traffic.sh   attacker-side test traffic (lab range only)
tests/make_test_pcap.py      builds a synthetic pcap (no real malware; EICAR is a harmless test string)
tests/verify.sh              offline test: replays the pcap and checks every rule fires
docs/                        setup, run/investigate, tuning guides
results/                     my investigations and tuning log
```

## Quick start
1. Build the lab: `docs/01-setup.md`
2. Offline rule check (no VMs needed): `pip install scapy && python3 tests/make_test_pcap.py && bash tests/verify.sh`
3. Live run: `docs/02-run-and-investigate.md`
4. Tune: `docs/03-tuning.md`

## Status
- [x] Rules written and syntax-checked (Suricata 7.0.3): 10 of 10 load, 10 of 10 fire on the synthetic pcap
- [ ] Live lab built (Ubuntu + Kali, host-only)
- [ ] Live test run completed, screenshots added
- [ ] At least 3 alerts investigated with Wireshark (results/)
- [ ] Tuning exercise completed

## Lessons learned
(Add after the live run. Example from the offline testing: `http.uri` is normalised, so `../` never matched until I switched to `http.uri.raw`.)

## Safety
Everything here targets a private host-only network. The script refuses any target outside 192.168.56.0/24. Do not point these tools at systems you do not own.
