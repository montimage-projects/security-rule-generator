#!/usr/bin/env bash
# Score every capture in parallel, then merge into $KIT_EXP/{scores,detection}<suffix>.csv
# Usage: score_all.sh [--out out|out-repaired] [score.py options]
set -euo pipefail
. "$(dirname "$0")/env.sh"
BIN="$(cd "$(dirname "$0")" && pwd)"
out=out; [ "${1:-}" = --out ] && { out="$2"; shift 2; }
awk -F'\t' 'NR>1{print $1}' "$KIT_EXP/captures.tsv" | xargs -P "${PAR:-5}" -I@ python3 "$BIN/score.py" --out "$out" --only @ "$@"
for k in scores detection; do
  first=1; for f in "$KIT_EXP"/score-parts/*."$out"."$k".csv; do
    if [ $first = 1 ]; then cat "$f"; first=0; else tail -n +2 "$f"; fi
  done > "$KIT_EXP/$k${out#out}.csv"
done
wc -l "$KIT_EXP/scores${out#out}.csv" "$KIT_EXP/detection${out#out}.csv"
