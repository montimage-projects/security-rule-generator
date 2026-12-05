#!/usr/bin/env bash
# Score every capture in parallel, then merge into <outdir>/{scores,detection,scores-roc}<suffix>.csv
# Usage: score_all.sh [--out out|out-repaired] [--outdir DIR] [score.py options]   (--out/--outdir first)
# Inputs come from $KIT_EXP; outputs go to --outdir, else $KIT_OUT, else $KIT_EXP.
set -euo pipefail
. "$(dirname "$0")/env.sh"
BIN="$(cd "$(dirname "$0")" && pwd)"
out=out; outdir="${KIT_OUT:-$KIT_EXP}"
while [ $# -gt 0 ]; do
  case "$1" in --out) out="$2"; shift 2 ;; --outdir) outdir="$2"; shift 2 ;; *) break ;; esac
done
awk -F'\t' 'NR>1{print $1}' "$KIT_EXP/captures.tsv" | xargs -P "${PAR:-5}" -I@ python3 "$BIN/score.py" --out "$out" --outdir "$outdir" --only @ "$@"
for k in scores detection roc; do
  dest="$outdir/$k${out#out}.csv"; [ $k = roc ] && dest="$outdir/scores-roc${out#out}.csv"
  first=1; for f in "$outdir"/score-parts/*."$out"."$k".csv; do
    [ -e "$f" ] || continue
    if [ $first = 1 ]; then cat "$f"; first=0; else tail -n +2 "$f"; fi
  done > "$dest"
done
wc -l "$outdir/scores${out#out}.csv" "$outdir/detection${out#out}.csv" "$outdir/scores-roc${out#out}.csv"
