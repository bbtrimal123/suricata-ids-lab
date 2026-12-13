# 02 - Run the tests and investigate

1. On the target: `sudo tail -f /var/log/suricata/fast.log` (and keep a second terminal for `eve.json`).
2. On Kali: `./scripts/generate-test-traffic.sh 192.168.56.10`
3. Start a capture on the target while you run it: `sudo tcpdump -i enp0s8 -w ~/lab-run1.pcap`
4. Verify alerts per rule:
   ```bash
   sudo jq -r 'select(.event_type=="alert") | [.timestamp,.alert.signature_id,.alert.signature,.src_ip,.dest_ip,.dest_port] | @tsv' /var/log/suricata/eve.json
   sudo jq -r 'select(.event_type=="alert") | .alert.signature' /var/log/suricata/eve.json | sort | uniq -c | sort -rn
   ```
5. Open `lab-run1.pcap` in Wireshark. For at least three alerts, find the packets that triggered them
   (filters: `icmp`, `tcp.flags.syn==1 && tcp.flags.ack==0`, `http.request`, `dns.qry.name contains "c2.lab"`).
6. Fill in `results/investigation-template.md` for each alert you investigate. Add your own screenshots.

## Record honestly
- Which rules fired, which did not, and why.
- What the base ET Open ruleset alerted on that your custom rules did not.
