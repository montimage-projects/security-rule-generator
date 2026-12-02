#!/usr/bin/env bash
# Copy the committable outputs into the bundle: aggregate CSVs and, per run, counts.tsv + status.
# alerts.tsv.gz, tuples.tsv and engine logs hold dataset addresses (CC BY-NC-ND) and stay here.
set -euo pipefail
. "$(dirname "$0")/env.sh"
EV="$ATT_BUNDLE/evidence"; mkdir -p "$EV/runs"
cp "$ATT_EXP/detection.csv" "$ATT_EXP/scores.csv" "$ATT_EXP/captures.tsv" "$EV/"
for d in "$ATT_EXP"/out/*/*/; do
  rs=$(basename "$(dirname "$d")"); n=$(basename "$d")
  [ -f "$d/status" ] || continue
  mkdir -p "$EV/runs/$rs/$n"
  cp "$d/status" "$EV/runs/$rs/$n/"
  [ -f "$d/counts.tsv" ] && cp "$d/counts.tsv" "$EV/runs/$rs/$n/"
done
# guard: nothing address-like may reach the bundle's runs/ or aggregate CSVs
if grep -rEl '([0-9]{1,3}\.){3}[0-9]{1,3}' "$EV/runs" "$EV/detection.csv" "$EV/scores.csv" "$EV/captures.tsv" 2>/dev/null; then
  echo "address-like strings found in the files above: do not commit" >&2; exit 1; fi
find "$EV/runs" -type f | wc -l
