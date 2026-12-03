#!/usr/bin/env bash
# Replay the Thursday pcap with every ruleset given, one parallel lane per ruleset.
# Usage: run_all.sh [ruleset...]   default: et-suricata et-snort3 community-snort3 et-snort2
#   ours: build_mmt.sh first, then run_all.sh snort suricata mmt   (or run_ours.sh)
# Run detached: tmux new -d -s cic 'bash run_all.sh'
set -u
. "$(dirname "$0")/env.sh"
BIN="$(cd "$(dirname "$0")" && pwd)"
sets=("$@"); [ ${#sets[@]} -gt 0 ] || sets=(et-suricata et-snort3 community-snort3 et-snort2)
mkdir -p "$CIC_EXP/logs"
echo "START $(date -Is) ${sets[*]}" | tee -a "$CIC_EXP/logs/run_all.log"
for rs in "${sets[@]}"; do
  ( bash "$BIN/run_one.sh" "$rs" thursday "$CIC_PCAP" > "$CIC_EXP/logs/lane-$rs.log" 2>&1
    echo "LANE $rs done $(date -Is) $(tail -1 "$CIC_EXP/logs/lane-$rs.log")" >> "$CIC_EXP/logs/run_all.log" ) &
done
wait
echo "ALLDONE $(date -Is) ${sets[*]}" | tee -a "$CIC_EXP/logs/run_all.log"
