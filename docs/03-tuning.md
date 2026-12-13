# 03 - Tuning exercise (false positives)

Rule `sid:1000013` alerts on every request with a `curl/` user-agent. In a real network that is mostly health checks and admin scripts.

**Task**
1. Run the traffic script, then make 20 normal `curl http://192.168.56.10/` requests from a "trusted monitoring host" IP (add a third VM or alias an IP on Kali, e.g. 192.168.56.30).
2. Count alerts for sid 1000013 and note how many are from the trusted host.
3. Tune it, trying each approach and comparing results:
   - **Suppress** by source in `/etc/suricata/threshold.config`:
     `suppress gen_id 1, sig_id 1000013, track by_src, ip 192.168.56.30`
   - **Rate-limit**: `threshold gen_id 1, sig_id 1000013, type limit, track by_src, count 1, seconds 300`
   - **Narrow the rule** so it only fires on sensitive paths.
4. Re-run and record the before/after alert counts in `results/tuning-log.md`.
5. Write two sentences on the trade-off: what could an attacker hide behind your suppression?
