#!/usr/bin/env bash
# Replay one ruleset on one pcap, stream the raw alerts into a compact table, delete the raw log.
# Usage: run_one.sh <ruleset> [name] [pcap]      (default: thursday $CIC_PCAP)
#   baselines (et_prep.sh): et-suricata (Suricata 7.0.17) | et-snort3 | community-snort3 (Snort 3.7.3.0)
#                           | et-snort2 (Snort 2.9.20, supplementary)
#   ours (the bundle):      snort (Snort 3, rules/*.rules) | suricata (Suricata 7, rules-suricata/*.rules)
#                           | mmt (mmt_sec_standalone with mmt-rules/*.xml compiled by build_mmt.sh)
# Vars (Snort and Suricata lanes only): baselines and ours use HOME_NET=$CIC_HOME_NET, EXTERNAL_NET=!$HOME_NET.
#   The mmt lane takes no HOME_NET (mmt_sec_standalone gets no variables): its status says vars=none.
#   Variants (own out dir each): <rs>-extany  same rules with EXTERNAL_NET=any (the internal portscan
#   192.168.10.8 -> 192.168.10.x is HOME->HOME and invisible to $EXTERNAL_NET rules otherwise);
#   snort-lab / suricata-lab  our rules with the skills' lab defaults HOME_NET=any EXTERNAL_NET=any.
# rules.sha256 in the out dir lists the sha256 of every rule file replayed (the writers may still edit them).
# A missing rules file writes rc=missing-rules to status and score.py reports the row as ERROR.
# Out: $CIC_EXP/out/<ruleset>/<name>/{alerts.tsv.gz,counts_raw.tsv,tuples.tsv,msgs.tsv,sample.tsv,status,run.log,engine log}
set -u
. "$(dirname "$0")/env.sh"
. "$(dirname "$0")/snort3_vars.sh"
BIN="$(cd "$(dirname "$0")" && pwd)"
SK="$CIC_REPO/skills"; RS="$CIC_EXP/rs"
rs="$1"; base="$rs"; name="${2:-thursday}"; p="${3:-$CIC_PCAP}"
od="$CIC_EXP/out/$rs/$name"; mkdir -p "$od"; st="$od/status"
rm -f "$od"/{alerts.tsv.gz,counts_raw.tsv,tuples.tsv,msgs.tsv,sample.tsv,counts.tsv}
start=$(date +%s)
echo -e "ruleset=$rs\tname=$name\tpcap=$(basename "$p")\tstarted=$(date -u +%FT%TZ)" > "$st"
SUR_VARS=(--var "HOME_NET=[$CIC_HOME_NET]" --var 'EXTERNAL_NET=!$HOME_NET')
case "$rs" in
  *-extany) base="${rs%-extany}"; SUR_VARS=(--var "HOME_NET=[$CIC_HOME_NET]" --var EXTERNAL_NET=any)
            SNORT_VARS_LUA="${SNORT_VARS_LUA/EXTERNAL_NET=\'!$CIC_HOME_NET\'/EXTERNAL_NET=\'any\'}"
            echo -e "vars=HOME_NET=$CIC_HOME_NET,EXTERNAL_NET=any" >> "$st" ;;
  snort-lab|suricata-lab) base="${rs%-lab}"; SUR_VARS=(); SNORT_VARS_LUA=""; echo -e "vars=lab(any,any)" >> "$st" ;;
  mmt) echo -e "vars=none (MMT takes no HOME_NET)" >> "$st" ;;
  *) echo -e "vars=HOME_NET=$CIC_HOME_NET,EXTERNAL_NET=!HOME_NET" >> "$st" ;;
esac

# snort.sh copy: Snort 3 timestamps with the year, in UTC (-y -U), plus the harness vars (--lua).
SNORT="$SK/snort-rule-generator/scripts/.snort-cic.sh"
if [ ! -x "$SNORT" ] || [ "$SK/snort-rule-generator/scripts/snort.sh" -nt "$SNORT" ]; then
  sed -e 's/ -k none -s 65535 -A alert_json / -k none -y -U -s 65535 -A alert_json /' \
      -e '/--lua "event_queue = { max_queue = 64, log = 64 }" \\$/a\    ${SNORT_VARS_LUA:+--lua "$SNORT_VARS_LUA"} \\' \
      "$SK/snort-rule-generator/scripts/snort.sh" > "$SNORT.tmp.$$"
  grep -q -- '-k none -y -U' "$SNORT.tmp.$$" && grep -q 'SNORT_VARS_LUA:+--lua' "$SNORT.tmp.$$" \
    || { echo "snort.sh replay line not found" >&2; exit 1; }
  chmod +x "$SNORT.tmp.$$"; mv "$SNORT.tmp.$$" "$SNORT"
fi
export SNORT_VARS_LUA

rc=0; analyzed=""
hashrules() { if [ -d "$1" ]; then (cd "$1" && sha256sum *.rules *.xml 2>/dev/null); else sha256sum "$1" | sed "s#  .*/#  #"; fi > "$od/rules.sha256"; }
need() { { [ -f "$1" ] && [ -s "$1" ]; } || ls "$1"/*.rules >/dev/null 2>&1 || ls "$1"/*.xml >/dev/null 2>&1 || { echo "missing rules $1 for ruleset $rs" >&2; echo -e "rc=missing-rules\tanalyzed=\tseconds=0" >> "$st"; exit 1; }; }
case "$base" in
  snort|et-snort3|community-snort3)
    if [ "$base" = snort ]; then rules="$CIC_BUNDLE/rules"; else rules="$RS/$base/rules.rules"; fi
    need "$rules"; hashrules "$rules"
    if [ -s "$RS/$base/filters.lua" ] && [ "$base" != snort ]; then   # thresholds snort2lua moved to event_filter
      cp "$RS/$base/filters.lua" "$od/filters.lua"; (cd "$RS/$base" && sha256sum filters.lua) >> "$od/rules.sha256"
      SNORT_VARS_LUA="$SNORT_VARS_LUA dofile('/out/filters.lua');"; echo -e "filters=filters.lua" >> "$st"
    fi
    "$SNORT" replay --rules "$rules" --pcap "$p" --out "$od" > "$od/run.log" 2>&1; rc=$?
    python3 -I "$BIN/alerts.py" snort "$od/alert_json.txt" "$od" >> "$od/run.log" 2>&1
    analyzed=$(awk '/analyzed:/{print $NF; exit}' "$od/snort.log" 2>/dev/null)
    rm -f "$od/alert_json.txt" "$od/rules.rules" "$od/filters.lua" ;;
  suricata|et-suricata)
    if [ "$base" = suricata ]; then rules="$CIC_BUNDLE/rules-suricata"; else rules="$RS/et-suricata/rules.rules"; fi
    need "$rules"; hashrules "$rules"
    "$SK/suricata-rule-generator/scripts/suricata.sh" replay --rules "$rules" --pcap "$p" --out "$od" ${SUR_VARS[@]+"${SUR_VARS[@]}"} > "$od/run.log" 2>&1; rc=$?
    python3 -I "$BIN/alerts.py" suricata "$od/eve.json" "$od" >> "$od/run.log" 2>&1
    analyzed=$(sed -n 's/.*read [0-9]* files\?, \([0-9]*\) packets.*/\1/p' "$od/suricata.log" 2>/dev/null | head -1)
    rm -f "$od/eve.json" "$od/fast.log" "$od/rules.rules" ;;
  mmt)
    ls "$CIC_EXP/mmt-run/rules/"*.so > /dev/null 2>&1 || need "$CIC_EXP/mmt-run/rules/(none: run build_mmt.sh)"
    hashrules "$CIC_BUNDLE/mmt-rules"
    rm -f "$od"/mmt-security-*.csv
    ( cd "$CIC_EXP/mmt-run" && LD_LIBRARY_PATH="$MMT_DPI_LIB" timeout 21600 "$MMT_SEC/mmt_sec_standalone" -t "$p" -f "$od/" ) > "$od/run.log" 2>&1; rc=$?
    cat "$od"/mmt-security-*.csv > "$od/mmt.csv" 2>/dev/null || : > "$od/mmt.csv"
    # #120: rebuild each alert's tuple from the pcap frame its event counter names; a timestamp mismatch fails the lane.
    # mmt_frames.py appends its guard counts and tuple_source to the status; a crash before that (exit 2: usage,
    # multi-file run, multi-section pcapng; or a traceback) leaves it to us.
    rm -f "$od/mmt.frames.csv"
    if [ "${MMT_FRAMES:-1}" = 1 ]; then
      # The guard's own exit goes to frames_rc; rc=97 only when the engine itself exited 0, so an engine
      # failure (124: timeout) keeps its rc.
      python3 -I "$BIN/mmt_frames.py" --status "$st" "$p" "$od/mmt.csv" "$od/mmt.frames.csv" >> "$od/run.log" 2>&1; frc=$?
      echo -e "frames_rc=$frc" >> "$st"
      if [ "$frc" = 0 ]; then
        mv "$od/mmt.frames.csv" "$od/mmt.csv"
      else
        if [ "$rc" = 0 ]; then rc=97; fi
        rm -f "$od/mmt.frames.csv"
        grep -q 'tuple_source=' "$st" || echo -e "tuple_source=guard_failed" >> "$st"
      fi
    else
      echo -e "tuple_source=printed_attributes" >> "$st"
    fi
    python3 -I "$BIN/alerts.py" mmt "$od/mmt.csv" "$od" >> "$od/run.log" 2>&1
    analyzed=$(awk '/messages received/{print $1; exit}' "$od/run.log")   # MMT counts messages, not packets
    echo -e "count_unit=messages" >> "$st"
    rm -f "$od"/mmt-security-*.csv "$od/mmt.csv" ;;
  et-snort2)
    need "$CIC_EXP/et2/conf/et-snort2.rules"; hashrules "$CIC_EXP/et2/conf/et-snort2.rules"
    rm -f "$od"/alert.csv*; : > "$od/alert.csv"; chmod 777 "$od"
    docker run --rm --network none --user "$(id -u):$(id -g)" \
      -v "$CIC_EXP/et2/conf:/conf:ro" -v "$(dirname "$p"):/pcaps:ro" -v "$od:/out" "$SNORT2_IMAGE" \
      -c /conf/snort.conf.et-snort2 -r "/pcaps/$(basename "$p")" -l /out -k none -y -U -N > "$od/snort.log" 2>&1; rc=$?
    analyzed=$(awk '/Analyzed:/{print $2; exit}' "$od/snort.log" 2>/dev/null)
    python3 -I "$BIN/alerts.py" snort2 "$od/alert.csv" "$od" $(ls "$od"/alert.csv.* 2>/dev/null) >> "$od/run.log" 2>&1
    rm -f "$od"/alert.csv* ;;
  *) echo "unknown ruleset $rs" >&2; exit 1 ;;
esac
end=$(date +%s)
echo -e "rc=$rc\tanalyzed=${analyzed:-?}\tseconds=$((end-start))" >> "$st"
echo "DONE $rs $name rc=$rc ${analyzed:-?}pkts $((end-start))s"
