#!/usr/bin/env bash
# Describe the available captures and profile all 110 flow CSVs.
# Output: $ATT_EXP/captures.tsv (also copied to the bundle: it holds no addresses)
#         $ATT_BUNDLE/evidence/flows_profile.tsv (per-CSV aggregate parse stats, all 110 files)
set -euo pipefail
. "$(dirname "$0")/env.sh"
BIN="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$ATT_EXP" "$ATT_BUNDLE/evidence"
python3 -I "$BIN/captures.py" "$ATT_DATA" > "$ATT_EXP/captures.tsv"
cp "$ATT_EXP/captures.tsv" "$ATT_BUNDLE/evidence/captures.tsv"
( cd "$ATT_DATA/flows" && python3 -I "$BIN/flows.py" *.csv ) > "$ATT_BUNDLE/evidence/flows_profile.tsv"
column -t -s$'\t' "$ATT_EXP/captures.tsv" | cut -c1-250
