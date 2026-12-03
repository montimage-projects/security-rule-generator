#!/usr/bin/env bash
# Copy the committable outputs into the bundle copy on the replay host ($CIC_BUNDLE/evidence); the Mac
# pulls evidence/ back with rsync (README). Raw alerts (alerts.tsv.gz), tuples.tsv and the engines'
# alert logs stay on the replay host; only aggregates, scoring CSVs and 50-line samples are copied.
set -euo pipefail
. "$(dirname "$0")/env.sh"
EV="$CIC_BUNDLE/evidence"; mkdir -p "$EV/runs"
cp "$CIC_EXP/scores.csv" "$CIC_EXP/per_attack.csv" "$CIC_EXP/noisy_sids.csv" "$EV/"
for d in "$CIC_EXP"/out/*/thursday/; do
  rs=$(basename "$(dirname "$d")")
  case "$rs" in oracle-*|null) continue;; esac
  [ -f "$d/status" ] || continue
  o="$EV/runs/$rs"; mkdir -p "$o"
  cp "$d/status" "$o/"
  for f in counts.tsv sample.tsv run.log rules.sha256; do [ -f "$d/$f" ] && cp "$d/$f" "$o/"; done
  # engine logs: the stats part only (no alerts in them)
  for f in snort.log suricata.log stats.log; do [ -f "$d/$f" ] && tail -c 400000 "$d/$f" > "$o/$f"; done
  for k in scores per_attack noisy; do f="$CIC_EXP/score-parts/$rs.$k.csv"; [ -s "$f" ] && cp "$f" "$o/$k.csv"; done
done
# every committed file must stay under 5 MB
big=$(find "$EV" -type f -size +5M); [ -z "$big" ] || { echo "files over 5 MB: $big" >&2; exit 1; }
find "$EV/runs" -type f | wc -l
