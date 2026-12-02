#!/usr/bin/env bash
# Replay every capture in captures.tsv with every ruleset given, one lane per ruleset,
# each lane running PAR captures at once (smallest captures first).
# Usage: run_all.sh [ruleset...]   default: et2-default et2-max et-suricata
#   ours: run_all.sh snort suricata mmt     (after build_mmt.sh)
# Run detached: tmux new -d -s att 'bash run_all.sh'
set -u
. "$(dirname "$0")/env.sh"
BIN="$(cd "$(dirname "$0")" && pwd)"
PAR="${PAR:-3}"
sets=("$@"); [ ${#sets[@]} -gt 0 ] || sets=(et2-default et2-max et-suricata)
mkdir -p "$ATT_EXP/logs"
echo "START $(date -Is) ${sets[*]}" | tee -a "$ATT_EXP/logs/run_all.log"
for rs in "${sets[@]}"; do
  ( awk -F'\t' 'NR>1{print $8"\t"$1"\t"$2}' "${CAPS:-$ATT_EXP/captures.tsv}" | sort -n | cut -f2,3 | tr '\t\n' '\0\0' | \
      xargs -0 -n 2 -P "$PAR" bash -c 'bash "$0"/run_one.sh "$1" "$2" "$3"' "$BIN" "$rs" \
      > "$ATT_EXP/logs/lane-$rs.log" 2>&1
    echo "LANE $rs done $(date -Is)" >> "$ATT_EXP/logs/run_all.log" ) &
done
wait
echo "ALLDONE $(date -Is)" | tee -a "$ATT_EXP/logs/run_all.log"
