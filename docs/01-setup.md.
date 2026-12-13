# 01 - Lab setup

## Architecture
```
 +-------------------+        host-only network 192.168.56.0/24        +----------------------------+
 | Kali (attacker)   | ---------------------------------------------> | Ubuntu 24.04 (target + IDS)|
 | 192.168.56.20     |                                                | 192.168.56.10              |
 +-------------------+                                                | Suricata, nginx, sshd      |
                                                                      +----------------------------+
```
Use a **host-only** network so nothing here can reach the internet or other devices.
Add a second NAT adapter to the Ubuntu VM temporarily if you need to `apt install`, then remove it.

## Steps (VirtualBox shown; VMware/UTM work the same way)
1. Create a host-only network (VirtualBox: File > Tools > Network Manager) with DHCP off, range 192.168.56.0/24.
2. Build two VMs: Ubuntu Server 24.04 (2 vCPU, 4 GB RAM) and Kali Linux (2 vCPU, 4 GB). Attach both to the host-only network.
3. Set static IPs (Ubuntu example, `/etc/netplan/01-lab.yaml`):
   ```yaml
   network:
     version: 2
     ethernets:
       enp0s8: {addresses: [192.168.56.10/24]}
   ```
   Apply with `sudo netplan apply`. Set Kali to 192.168.56.20.
4. On Ubuntu install the tools:
   ```bash
   sudo add-apt-repository ppa:oisf/suricata-stable -y
   sudo apt update && sudo apt install -y suricata jq nginx openssh-server
   ```
5. Edit `/etc/suricata/suricata.yaml`:
   - `HOME_NET: "[192.168.56.0/24]"`
   - under `af-packet:` set `interface: enp0s8`
   - under `rule-files:` add `- local.rules`
6. Install the rules and base ruleset:
   ```bash
   sudo suricata-update
   sudo cp rules/local.rules /var/lib/suricata/rules/local.rules
   sudo suricata -T -c /etc/suricata/suricata.yaml -v     # must say rules loaded, 0 failed
   sudo systemctl restart suricata
   ```
7. Confirm it is running: `sudo systemctl status suricata` and `sudo tail -f /var/log/suricata/fast.log`.

## Take a snapshot of both VMs now. You will want a clean state to return to.
