#!/usr/bin/env bash
# Extract only the pcaps and label files, then describe each capture:
# packet count, link type, label count, first attack packet, train/execute split.
# Output: $KIT_EXP/captures.tsv
set -euo pipefail
. "$(dirname "$0")/env.sh"
cd "$KIT_DATA"
# The UCI zip holds one dir per attack with gzipped files; the pcaps are .pcap.gz or .pcapng.gz.
# The 115-feature *_dataset.csv.gz files (~17 GB) are not extracted.
[ -d extracted ] || { mkdir -p extracted; unzip -o -q kitsune.zip '*_pcap.pcap*.gz' '*_labels.csv.gz' description.txt -d extracted; }
find extracted -name '*.gz' -print0 | xargs -0 -P 9 -n 1 gunzip -f
python3 "$(dirname "$0")/split.py" "$KIT_DATA/extracted" > "$KIT_EXP/captures.tsv"
column -t "$KIT_EXP/captures.tsv"
