#!/usr/bin/env bash
# Replay every capture in captures.tsv with every ruleset given (default: all four),
# one lane per ruleset, each lane running PAR captures at once.
# Usage: run_all.sh [ruleset...]     (run detached: tmux new -d 'bash run_all.sh')
# Secondary run on the repaired captures:
#   CAPS=$KIT_EXP/captures-repaired.tsv OUT_SUFFIX=-repaired run_all.sh
set -u
. "$(dirname "$0")/env.sh"
BIN="$(cd "$(dirname "$0")" && pwd)"
PAR="${PAR:-3}"
sets=("$@"); [ ${#sets[@]} -gt 0 ] || sets=(snort suricata mmt et-suricata)
mkdir -p "$KIT_EXP/logs"
echo "START $(date -Is) ${sets[*]}" | tee -a "$KIT_EXP/logs/run_all.log"
for rs in "${sets[@]}"; do
  ( awk -F'\t' 'NR>1{print $1"\t"$2}' "${CAPS:-$KIT_EXP/captures.tsv}" | tr '\t\n' '\0\0' | \
      xargs -0 -n 2 -P "$PAR" bash -c 'bash "$0"/run_one.sh "$1" "$2" "$3"' "$BIN" "$rs" \
      > "$KIT_EXP/logs/lane-$rs.log" 2>&1
    echo "LANE $rs done $(date -Is)" >> "$KIT_EXP/logs/run_all.log" ) &
done
wait
echo "ALLDONE $(date -Is)" | tee -a "$KIT_EXP/logs/run_all.log"
