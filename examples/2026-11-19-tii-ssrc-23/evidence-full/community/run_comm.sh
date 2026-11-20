#!/usr/bin/env bash
# Drive community-rules replay over all 32 full pcaps, both engines, sequential.
set -u
F="$HOME/workspace/montimage-projects/security-rule-generator-tii/experiments/tii-ssrc-23/full"
while IFS=$'\t' read -r name pcap _; do
  "$F/bin/run_one_comm.sh" suricata "$name" "$pcap"
done < "$F/pcaps.tsv"
while IFS=$'\t' read -r name pcap _; do
  "$F/bin/run_one_comm.sh" snort "$name" "$pcap"
done < "$F/pcaps.tsv"
echo ALLDONE
