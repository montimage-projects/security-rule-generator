#!/usr/bin/env bash
# Score every capture in parallel, merge into $ATT_EXP/{detection,scores}.csv.
# Usage: score_all.sh [score.py options, e.g. --rulesets et2-default,et2-max,et-suricata]
set -euo pipefail
. "$(dirname "$0")/env.sh"
BIN="$(cd "$(dirname "$0")" && pwd)"
rm -f "$ATT_EXP"/score-parts/*.csv
awk -F'\t' 'NR>1{print $1}' "$ATT_EXP/captures.tsv" | xargs -P "${PAR:-6}" -I@ python3 -I "$BIN/score.py" --only @ "$@"
for k in detection scores; do
  first=1; for f in "$ATT_EXP"/score-parts/*."$k".csv; do
    if [ $first = 1 ]; then cat "$f"; first=0; else tail -n +2 "$f"; fi
  done > "$ATT_EXP/$k.csv"
done
wc -l "$ATT_EXP/detection.csv" "$ATT_EXP/scores.csv"
