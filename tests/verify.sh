#!/usr/bin/env bash
# Offline regression test: replays tests/lab_test.pcap and checks every rule fires.
# Needs: suricata, jq. Run from repo root: bash tests/verify.sh
set -euo pipefail
OUT=$(mktemp -d)
cat > "$OUT/test.yaml" <<YAML
%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[192.168.56.0/24]"
    EXTERNAL_NET: "any"
default-rule-path: $(pwd)/rules
rule-files: [local.rules]
classification-file: /etc/suricata/classification.config
reference-config-file: /etc/suricata/reference.config
outputs:
  - eve-log: {enabled: yes, filetype: regular, filename: eve.json, types: [alert]}
app-layer:
  protocols: {http: {enabled: yes}, dns: {enabled: yes}}
YAML
suricata -c "$OUT/test.yaml" -r tests/lab_test.pcap -k none -l "$OUT" >/dev/null 2>&1
fail=0
for sid in $(grep -oP 'sid:\K[0-9]+' rules/local.rules); do
  n=$(jq -r "select(.event_type==\"alert\" and .alert.signature_id==$sid) | .alert.signature_id" "$OUT/eve.json" | wc -l)
  if [ "$n" -gt 0 ]; then echo "PASS sid:$sid ($n alerts)"; else echo "FAIL sid:$sid (no alert)"; fail=1; fi
done
exit $fail
