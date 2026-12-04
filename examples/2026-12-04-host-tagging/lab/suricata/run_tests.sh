#!/usr/bin/env bash
# Host-tagging #96 Suricata lab tests (any host with Docker; Suricata runs only in suricata.sh's pinned image).
# test_rule.sh per sid on the mirai-tag pair plus the attached default benign-noise scenarios, one combined replay
# of the three rules (one alert, then tagged traffic under distinct sids), check_tags.py on it and on a
# short-expire copy (expire 3), the sensitivity mutations and the lint probe for an xbit name mismatch.
# Usage: N=<benign-noise lab out/ dir> lab/suricata/run_tests.sh > lab/suricata/test-results.txt
set -u
H=$(cd "$(dirname "$0")/../.." && pwd)          # this bundle
SS=$H/../../skills/suricata-rule-generator/scripts
RS=$H/rules-suricata
L=$H/lab/mmt/cyberlab/mirai-tag/out
CT=$H/scripts/check_tags.py
N=${N:?set N to the cyberlab benign-noise lab out/ dir (the default benign set, as attached in #95)}
T=$(mktemp -d "${TMPDIR:-/tmp}/ht-suricata.XXXXXX"); trap 'rm -rf "$T"' EXIT
NOSCAN="win-keepalive tls-retry-reset browser-cdn-burst dns rdp smb"
DET=$RS/1095001.mirai_scan_tag_host.rules FROM=$RS/1095002.mirai_tagged_host_from.rules TO=$RS/1095003.mirai_tagged_host_to.rules
# 1. gated runs. Attached scenarios per lab-traffic.md: a scanner fingerprint (T1046) excludes internet-scan (--extra).
for r in "$DET:1095001" "$FROM:1095002" "$TO:1095003"; do
  f=${r%:*} sid=${r##*:}; args=(--attack "$L/attack.pcap" --benign "$L/benign.pcap")
  for s in $NOSCAN; do args+=(--benign "$N/$s.pcap"); done
  echo "### sid $sid: test_rule.sh --rule rules-suricata/$(basename "$f") --sid $sid --attack attack.pcap --benign benign.pcap + $NOSCAN --extra internet-scan"
  "$SS/test_rule.sh" --rule "$f" --sid "$sid" "${args[@]}" --extra "$N/internet-scan.pcap" 2>&1 | grep -E '^(PASS|FAIL|NOTE|RESULT)' | cut -c1-200
done
# 2. one combined replay per trace: the detector and both tag rules loaded together
for t in attack benign; do
  tshark -r "$L/$t.pcap" -T fields -E separator=/t -e frame.number -e frame.time_epoch -e eth.src -e eth.dst -e ip.src -e ip.dst -e arp.opcode > "$T/$t.tsv"
  echo "### combined replay $t.pcap: suricata.sh replay --rules 1095001 1095002 1095003"
  "$SS/suricata.sh" replay --rules "$DET" "$FROM" "$TO" --pcap "$L/$t.pcap" --out "$T/comb-$t" | grep -E '^(PASS|FAIL)'
  "$SS/suricata.sh" count --alerts "$T/comb-$t/eve.json"
done
# 3. tag checks: the same check_tags.py as MMT, on the eve.json (Suricata allowances in its --help)
ct() { # label eve trace check_tags args...
  local label=$1 eve=$2 t=$3; shift 3
  echo "### check_tags $label: $*"
  python3 "$CT" --frames "$T/$t.tsv" --eve "$eve" --detector 1095001 --host 198.51.100.226 \
    --bystander 198.51.100.253 --bystander 198.51.100.225 "$@"
}
ct from-attack "$T/comb-attack/eve.json" attack --tag 1095002 --key ip-src --ttl 300 --expect-detections
ct to-attack   "$T/comb-attack/eve.json" attack --tag 1095003 --key ip-dst --ttl 300 --expect-detections
ct from-benign "$T/comb-benign/eve.json" benign --tag 1095002 --key ip-src --ttl 300
ct to-benign   "$T/comb-benign/eve.json" benign --tag 1095003 --key ip-dst --ttl 300
# 4. expiry: test-only copies with expire 3 instead of 300
mkdir -p "$T/exp3"; for f in "$DET" "$FROM" "$TO"; do sed 's/expire 300;/expire 3;/' "$f" > "$T/exp3/$(basename "$f")"; done
echo "### expire 3: $(cat "$T"/exp3/*.rules | grep -c 'expire 3;') rule(s) changed"
"$SS/suricata.sh" replay --rules "$T"/exp3/*.rules --pcap "$L/attack.pcap" --out "$T/exp3-attack" | grep -E '^(PASS|FAIL)'
"$SS/suricata.sh" count --alerts "$T/exp3-attack/eve.json"
ct from-attack-expire3 "$T/exp3-attack/eve.json" attack --tag 1095002 --key ip-src --ttl 3 --expect-detections
ct to-attack-expire3   "$T/exp3-attack/eve.json" attack --tag 1095003 --key ip-dst --ttl 3 --expect-detections
# 5. sensitivity: a misspelt xbit name in the tag rule, and a detector whose xbit never expires
mkdir -p "$T/mut"
sed 's/xbits:isset,mirai_infected,/xbits:isset,mirai_infekted,/' "$FROM" > "$T/mut/1095002.rules"
echo "### mutation isset-name: tag rule checks mirai_infekted"
"$SS/test_rule.sh" --rule "$T/mut/1095002.rules" --sid 1095002 --attack "$L/attack.pcap" --benign "$L/benign.pcap" 2>&1 | grep -E '^(PASS|FAIL) (lint|attack)|^RESULT'
sed 's/,expire 3;/;/' "$T/exp3/$(basename "$DET")" > "$T/mut/1095001.rules"
"$SS/suricata.sh" replay --rules "$T/mut/1095001.rules" "$T/exp3/$(basename "$FROM")" --pcap "$L/attack.pcap" --out "$T/mut-noexp" > /dev/null
echo "### mutation no-expire: detector without expire, tag rule helper with expire 3"
python3 "$CT" --frames "$T/attack.tsv" --eve "$T/mut-noexp/eve.json" --detector 1095001 --tag 1095002 --key ip-src \
  --host 198.51.100.226 --ttl 3 --expect-detections | grep -E '^(FAIL|RESULT)'
# 6. lint probe: an isset whose xbit no rule sets
printf 'alert ip any any -> any any (msg:"probe"; xbits:isset,never_set,track ip_src; sid:1095901; rev:1;)\n' > "$T/mismatch.rules"
echo "### lint probe: xbits:isset on a name no rule sets"
"$SS/suricata.sh" lint --rules "$T/mismatch.rules" | grep -E '^(PASS|FAIL)'
