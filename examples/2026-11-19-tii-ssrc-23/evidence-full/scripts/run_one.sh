#!/usr/bin/env bash
# Run one engine on one full pcap; aggregate alerts; drop raw alert logs.
# Usage: run_one.sh {snort|suricata|mmt} <name> <pcap_path>
set -u
E="$HOME/workspace/montimage-projects/security-rule-generator-tii/experiments/tii-ssrc-23"
SK="$HOME/workspace/montimage-projects/security-rule-generator-tii/skills"
SEC="$HOME/workspace/montimage/mmt-security-tii"
F="$E/full"
export LD_LIBRARY_PATH="$HOME/mmt-latest/dpi/lib"

eng="$1"; name="$2"; p="$3"
od="$F/out/$eng/$name"
mkdir -p "$od"
st="$od/status"
start=$(date +%s)
echo -e "engine=$eng\tname=$name\tpcap=$p" > "$st"

case "$eng" in
  snort)
    "$SK/snort-rule-generator/scripts/snort.sh" replay --rules "$E/rules" \
      --pcap "$p" --out "$od" > "$od/run.log" 2>&1
    rc=$?
    python3 "$F/bin/agg_ids.py" snort "$od/alert_json.txt" "$od" >> "$od/run.log" 2>&1
    analyzed=$(awk '/analyzed:/{print $NF; exit}' "$od/snort.log" 2>/dev/null)
    rm -f "$od/alert_json.txt" "$od/rules.rules"
    ;;
  suricata)
    "$SK/suricata-rule-generator/scripts/suricata.sh" replay --rules "$E/rules-suricata" \
      --pcap "$p" --out "$od" > "$od/run.log" 2>&1
    rc=$?
    python3 "$F/bin/agg_ids.py" suricata "$od/eve.json" "$od" >> "$od/run.log" 2>&1
    analyzed=$(sed -n 's/.*read [0-9]* files\?, \([0-9]*\) packets.*/\1/p' "$od/suricata.log" 2>/dev/null | head -1)
    rm -f "$od/eve.json" "$od/rules.rules"
    ;;
  mmt)
    ( cd "$E/eval/mmt-run" && timeout 1800 "$SEC/mmt_sec_standalone" -t "$p" -f "$od/" ) > "$od/run.log" 2>&1
    rc=$?
    csv=$(ls "$od"/mmt-security-*.csv 2>/dev/null | head -1)
    if [ -n "$csv" ]; then
      python3 "$F/bin/agg_mmt.py" "$csv" "$od" >> "$od/run.log" 2>&1
    fi
    analyzed=""
    ;;
esac
end=$(date +%s)
echo -e "rc=$rc\tanalyzed=${analyzed:-?}\tseconds=$((end-start))" >> "$st"
echo "DONE $eng $name rc=$rc ${analyzed:-?}pkts $((end-start))s"
