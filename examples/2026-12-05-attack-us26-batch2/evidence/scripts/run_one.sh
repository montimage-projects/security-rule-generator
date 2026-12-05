#!/usr/bin/env bash
# Replay one ruleset on one capture, keep a compact per-alert table, delete the raw log.
# Usage: run_one.sh <ruleset> <name> <pcap>
#   ours:      snort (Snort 3, evidence/replay/snort.rules) | suricata (Suricata 7, evidence/replay/suricata.rules)
#              | mmt (mmt_sec_standalone with the rules build_mmt.sh compiled from mmt-rules/*.xml)
#   baselines: et2-default | et2-max (Snort 2.9.20, ET Open for Snort 2.9; et_prep.sh)
#              | et-suricata (Suricata 7.0.17, ET Open enabled rules)
#   (et2-max-nodeleted is not replayed: score.py derives it from the et2-max alerts)
# Our rules are read from one concatenated file per engine, as in the Kitsune bundle:
#   evidence/replay/snort.rules, evidence/replay/suricata.rules; MMT from mmt-rules/*.xml (build_mmt.sh).
# A missing rules file writes rc=missing-rules to status and score.py reports the row as ERROR.
# Out: $ATT_EXP/out/<ruleset>/<name>/{alerts.tsv.gz,counts_raw.tsv,tuples.tsv,status,run.log,engine log}
# Only counts.tsv (written by score.py) and status are copied into the bundle (collect.sh).
set -u
. "$(dirname "$0")/env.sh"
BIN="$(cd "$(dirname "$0")" && pwd)"
SK="$ATT_REPO/skills"
rs="$1"; name="$2"; p="${3/#\~/$HOME}"     # captures.tsv writes paths with ~
od="$ATT_EXP/out/$rs/$name"; mkdir -p "$od"; st="$od/status"
rm -f "$od/alerts.tsv.gz" "$od/counts_raw.tsv" "$od/tuples.tsv" "$od/counts.tsv"
start=$(date +%s)
echo -e "ruleset=$rs\tname=$name\tpcap=$(basename "$p")" > "$st"
HOME_VARS=(--var "HOME_NET=[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]" --var EXTERNAL_NET=any)

# snort.sh copy whose Snort 3 timestamps carry the year and are UTC (-y -U); the captures span
# Feb-Mar 2018 and the scorer matches alert times to flow windows. Kept next to snort.sh because
# the script finds its Dockerfile relative to itself.
SNORT="$SK/snort-rule-generator/scripts/.snort-att.sh"
if [ ! -x "$SNORT" ] || [ "$SK/snort-rule-generator/scripts/snort.sh" -nt "$SNORT" ]; then
  sed 's/ -k "$ck" -s 65535 -A alert_json / -k "$ck" -y -U -s 65535 -A alert_json /' \
    "$SK/snort-rule-generator/scripts/snort.sh" > "$SNORT.tmp"
  grep -q -- '-k "$ck" -y -U' "$SNORT.tmp" || { echo "snort.sh replay line not found" >&2; exit 1; }
  chmod +x "$SNORT.tmp"; mv "$SNORT.tmp" "$SNORT"
fi

rc=0; analyzed=""
need() { [ -s "$1" ] || { echo "missing rules file $1 for ruleset $rs" >&2; echo -e "rc=missing-rules\tanalyzed=\tseconds=0" >> "$st"; exit 1; }; }
case "$rs" in
  snort)
    need "$ATT_BUNDLE/evidence/replay/snort.rules"
    "$SNORT" replay --rules "$ATT_BUNDLE/evidence/replay/snort.rules" --pcap "$p" --out "$od" > "$od/run.log" 2>&1; rc=$?
    python3 -I "$BIN/alerts.py" snort "$od/alert_json.txt" "$od" >> "$od/run.log" 2>&1
    analyzed=$(awk '/analyzed:/{print $NF; exit}' "$od/snort.log" 2>/dev/null)
    rm -f "$od/alert_json.txt" "$od/rules.rules" ;;
  suricata|et-suricata)
    if [ "$rs" = suricata ]; then rules="$ATT_BUNDLE/evidence/replay/suricata.rules"; vars=()
    else rules="$ATT_EXP/et/enabled.rules"; vars=("${HOME_VARS[@]}"); fi
    need "$rules"
    "$SK/suricata-rule-generator/scripts/suricata.sh" replay --rules "$rules" --pcap "$p" --out "$od" "${vars[@]}" > "$od/run.log" 2>&1; rc=$?
    python3 -I "$BIN/alerts.py" suricata "$od/eve.json" "$od" >> "$od/run.log" 2>&1
    analyzed=$(sed -n 's/.*read [0-9]* files\?, \([0-9]*\) packets.*/\1/p' "$od/suricata.log" 2>/dev/null | head -1)
    rm -f "$od/eve.json" "$od/rules.rules" ;;
  mmt)
    ls "$ATT_EXP/mmt-run/rules/"*.so > /dev/null 2>&1 || need "$ATT_EXP/mmt-run/rules/(none: run build_mmt.sh)"
    rm -f "$od"/mmt-security-*.csv
    ( cd "$ATT_EXP/mmt-run" && LD_LIBRARY_PATH="$MMT_DPI_LIB" timeout 7200 "$MMT_SEC/mmt_sec_standalone" -t "$p" -f "$od/" ) > "$od/run.log" 2>&1; rc=$?
    cat "$od"/mmt-security-*.csv > "$od/mmt.csv" 2>/dev/null || : > "$od/mmt.csv"
    python3 -I "$BIN/alerts.py" mmt "$od/mmt.csv" "$od" >> "$od/run.log" 2>&1
    rm -f "$od"/mmt-security-*.csv "$od/mmt.csv" ;;
  et2-default|et2-max)
    need "$ATT_EXP/et2/conf/$rs.rules"
    # Snort 2.9.20, stock Debian preprocessors, ET Open for Snort 2.9 (et_prep.sh)
    rm -f "$od"/alert.csv*; : > "$od/alert.csv"
    docker run --rm --network none --user "$(id -u):$(id -g)" \
      -v "$ATT_EXP/et2/conf:/conf:ro" -v "$(dirname "$p"):/pcaps:ro" -v "$od:/out" "$SNORT2_IMAGE" \
      -c "/conf/snort.conf.$rs" -r "/pcaps/$(basename "$p")" -l /out -k none -y -U -N > "$od/snort.log" 2>&1; rc=$?
    analyzed=$(awk '/Analyzed:/{print $2; exit}' "$od/snort.log" 2>/dev/null)
    # alert_csv rotates at 128 MB (alert.csv.<time>): parse every piece
    python3 -I "$BIN/alerts.py" snort2 "$od/alert.csv" "$od" $(ls "$od"/alert.csv.* 2>/dev/null) > "$od/run.log" 2>&1
    echo "alert_csv pieces: $(ls "$od"/alert.csv* | wc -l)" >> "$od/run.log"
    rm -f "$od"/alert.csv* ;;
  *) echo "unknown ruleset $rs" >&2; exit 1 ;;
esac
end=$(date +%s)
echo -e "rc=$rc\tanalyzed=${analyzed:-?}\tseconds=$((end-start))" >> "$st"
echo "DONE $rs $name rc=$rc ${analyzed:-?}pkts $((end-start))s"
