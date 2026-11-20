#!/usr/bin/env bash
# Replay one full pcap through the COMMUNITY rulesets; aggregate; drop raw logs.
# Usage: run_one_comm.sh {snort|suricata} <name> <pcap_path>
set -u
E="$HOME/workspace/montimage-projects/security-rule-generator-tii/experiments/tii-ssrc-23"
SK="$HOME/workspace/montimage-projects/security-rule-generator-tii/skills"
F="$E/full"
C="$E/eval/community"
eng="$1"; name="$2"; p="$3"
od="$F/out-comm/$eng/$name"
mkdir -p "$od"
st="$od/status"
start=$(date +%s)
echo -e "engine=$eng\tname=$name\tpcap=$p" > "$st"
if [ "$eng" = snort ]; then
  "$SK/snort-rule-generator/scripts/snort.sh" replay --rules "$C/snort-community.rules" \
    --pcap "$p" --out "$od" > "$od/run.log" 2>&1
  rc=$?
  python3 "$F/bin/agg_ids.py" snort "$od/alert_json.txt" "$od" >> "$od/run.log" 2>&1
  rm -f "$od/alert_json.txt" "$od/rules.rules"
else
  "$SK/suricata-rule-generator/scripts/suricata.sh" replay --rules "$C/et-subset.rules" \
    --pcap "$p" --out "$od" > "$od/run.log" 2>&1
  rc=$?
  python3 "$F/bin/agg_ids.py" suricata "$od/eve.json" "$od" >> "$od/run.log" 2>&1
  rm -f "$od/eve.json" "$od/rules.rules"
fi
end=$(date +%s)
tot=$(awk -F"\t" "{s+=\$2} END{print s}" "$od/counts.tsv" 2>/dev/null)
echo -e "rc=$rc\tseconds=$((end-start))\talerts=${tot:-0}" >> "$st"
echo "DONE $eng $name rc=$rc alerts=${tot:-0} ${#} ${end-start}s"
