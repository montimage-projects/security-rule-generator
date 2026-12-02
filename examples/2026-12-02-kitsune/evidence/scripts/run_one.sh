#!/usr/bin/env bash
# Replay one ruleset on one full capture, keep a per-alert table, drop the raw log.
# Usage: run_one.sh <ruleset> <name> <pcap>
#   ruleset: snort | suricata | mmt (our rules)  |  et-suricata (ET Open, as shipped)
# Out: $KIT_EXP/out/<ruleset>/<name>/{alerts.tsv.gz,counts.tsv,tuples.tsv,sample.txt,status,run.log,engine log}
set -u
. "$(dirname "$0")/env.sh"
BIN="$(cd "$(dirname "$0")" && pwd)"
SK="$KIT_REPO/skills"
rs="$1"; name="$2"; p="$3"
# OUT_SUFFIX=-repaired for the secondary run on the repaired captures
od="$KIT_EXP/out${OUT_SUFFIX:-}/$rs/$name"; mkdir -p "$od"; st="$od/status"
start=$(date +%s)
echo -e "ruleset=$rs\tname=$name\tpcap=$p" > "$st"

# snort.sh with the alert_json fields the scorer needs (pkt_num maps an alert to its packet)
# (kept next to snort.sh: the script finds its Dockerfile relative to itself)
SNORT="$SK/snort-rule-generator/scripts/.snort-pkt.sh"
if [ ! -x "$SNORT" ]; then
  sed "s/fields = 'timestamp gid sid rev msg proto src_addr src_port dst_addr dst_port service'/fields = 'pkt_num timestamp gid sid rev msg proto src_addr src_port dst_addr dst_port eth_src eth_dst service'/" \
    "$SK/snort-rule-generator/scripts/snort.sh" > "$SNORT"
  chmod +x "$SNORT"
  grep -q "pkt_num timestamp" "$SNORT" || { echo "snort.sh fields line not found" >&2; exit 1; }
  # optional extra Lua (SNORT_EXTRA_LUA), e.g. to enable Snort's built-in rules
  sed -i 's/--lua "event_queue = { max_queue = 64, log = 64 }"/--lua "event_queue = { max_queue = 64, log = 64 }; ${SNORT_EXTRA_LUA:-}"/' "$SNORT"
  grep -q 'SNORT_EXTRA_LUA' "$SNORT" || { echo "snort.sh event_queue line not found" >&2; exit 1; }
fi

case "$rs" in
  snort)
    "$SNORT" replay --rules "$KIT_BUNDLE/evidence/replay/snort.rules" --pcap "$p" --out "$od" > "$od/run.log" 2>&1; rc=$?
    python3 "$BIN/alerts.py" snort "$od/alert_json.txt" "$od" >> "$od/run.log" 2>&1
    analyzed=$(awk '/analyzed:/{print $NF; exit}' "$od/snort.log" 2>/dev/null)
    rm -f "$od/alert_json.txt" "$od/rules.rules" ;;
  suricata|et-suricata)
    vars=()
    if [ "$rs" = suricata ]; then rules="$KIT_BUNDLE/evidence/replay/suricata.rules"   # all our rules in one file
    else rules="$KIT_EXP/et/enabled.rules"   # ET Open as shipped: only rules enabled by default
      # ET's negated groups (!$HOME_NET) need a real HOME_NET; the testbed is RFC 1918 on both sides
      vars=(--var "HOME_NET=[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]" --var EXTERNAL_NET=any); fi
    "$SK/suricata-rule-generator/scripts/suricata.sh" replay --rules "$rules" --pcap "$p" --out "$od" "${vars[@]}" > "$od/run.log" 2>&1; rc=$?
    python3 "$BIN/alerts.py" suricata "$od/eve.json" "$od" >> "$od/run.log" 2>&1
    analyzed=$(sed -n 's/.*read [0-9]* files\?, \([0-9]*\) packets.*/\1/p' "$od/suricata.log" 2>/dev/null | head -1)
    rm -f "$od/eve.json" "$od/rules.rules" ;;
  mmt)
    rm -f "$od"/mmt-security-*.csv
    ( cd "$KIT_EXP/mmt-run" && LD_LIBRARY_PATH="$MMT_DPI_LIB" timeout 7200 "$MMT_SEC/mmt_sec_standalone" -t "$p" -f "$od/" ) > "$od/run.log" 2>&1; rc=$?
    cat "$od"/mmt-security-*.csv > "$od/mmt.csv" 2>/dev/null || : > "$od/mmt.csv"
    python3 "$BIN/alerts.py" mmt "$od/mmt.csv" "$od" >> "$od/run.log" 2>&1
    analyzed=""
    rm -f "$od"/mmt-security-*.csv "$od/mmt.csv" ;;
  # ---- public rulesets for comparison ($KIT_EXP/public/, see evidence/public/README.md)
  comm-snort|snort-inspectors)
    if [ "$rs" = comm-snort ]; then rules="$KIT_EXP/public/comm-snort.rules"; extra=""; gids=""
    else rules="$KIT_EXP/public/empty.rules"; : > "$rules"
      # Snort's own port_scan (gid 122) and arp_spoof (gid 112) inspectors, as configured in the
      # image's snort.lua; they alert only with built-in rules on. Other built-in gids (decoder
      # events such as 116:6 on every 200-byte-cut frame) are dropped from the alert table.
      extra="ips = { enable_builtin_rules = true, variables = default_variables }"; gids="112,122"; fi
    SNORT_EXTRA_LUA="$extra" "$SNORT" replay --rules "$rules" --pcap "$p" --out "$od" > "$od/run.log" 2>&1; rc=$?
    ALERT_GIDS="$gids" python3 "$BIN/alerts.py" snort "$od/alert_json.txt" "$od" >> "$od/run.log" 2>&1
    analyzed=$(awk '/analyzed:/{print $NF; exit}' "$od/snort.log" 2>/dev/null)
    rm -f "$od/alert_json.txt" "$od/rules.rules" ;;
  suricata-events|hunting-suricata|pt-suricata)
    case "$rs" in suricata-events) rules="$KIT_EXP/public/suricata-events.rules";;
      hunting-suricata) rules="$KIT_EXP/public/hunting-enabled.rules";; pt-suricata) rules="$KIT_EXP/public/pt.rules";; esac
    "$SK/suricata-rule-generator/scripts/suricata.sh" replay --rules "$rules" --pcap "$p" --out "$od" \
      --var "HOME_NET=[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]" --var EXTERNAL_NET=any > "$od/run.log" 2>&1; rc=$?
    python3 "$BIN/alerts.py" suricata "$od/eve.json" "$od" >> "$od/run.log" 2>&1
    analyzed=$(sed -n 's/.*read [0-9]* files\?, \([0-9]*\) packets.*/\1/p' "$od/suricata.log" 2>/dev/null | head -1)
    rm -f "$od/eve.json" "$od/rules.rules" ;;
  *) echo "unknown ruleset $rs" >&2; exit 1 ;;
esac
end=$(date +%s)
echo -e "rc=$rc\tanalyzed=${analyzed:-?}\tseconds=$((end-start))" >> "$st"
echo "DONE $rs $name rc=$rc ${analyzed:-?}pkts $((end-start))s"
