#!/usr/bin/env bash
# Run one engine over every pcap in pcaps.tsv (already size-sorted, big first).
# Usage: lane.sh {snort|suricata|mmt} <parallel>
set -u
E="$HOME/workspace/montimage-projects/security-rule-generator-tii/experiments/tii-ssrc-23"
F="$E/full"
eng="$1"; par="${2:-2}"
export F eng
awk -v e="$eng" '{print $1"\t"$2}' "$F/pcaps.tsv" | \
  xargs -P "$par" -n 2 -I@ bash -c 'a=( @ ); "$F/bin/run_one.sh" "$eng" "${a[0]}" "${a[1]}"' \
  > "$F/logs/lane-$eng.log" 2>&1
echo "LANE $eng done $(date +%H:%M:%S)" >> "$F/logs/lane-$eng.log"
