#!/usr/bin/env bash
# Secondary input: the same captures with each IP length field shrunk to the
# captured bytes (tcprewrite --fixlen=trunc), so Snort/Suricata decode the
# 200-byte-truncated frames instead of dropping them as truncated. No byte is
# added; packet order and count are unchanged, so the labels still align.
# Output: $KIT_DATA/repaired/<name>.pcap and $KIT_EXP/captures-repaired.tsv
set -euo pipefail
. "$(dirname "$0")/env.sh"
mkdir -p "$KIT_DATA/repaired"
awk -F'\t' 'NR>1{print $1"\t"$2}' "$KIT_EXP/captures.tsv" | while IFS=$'\t' read -r n p; do
  o="$KIT_DATA/repaired/$n.pcap"
  [ -s "$o" ] || { editcap -F pcap "$p" "$o.in.pcap" && tcprewrite --fixlen=trunc --infile="$o.in.pcap" --outfile="$o" && rm -f "$o.in.pcap"; }
  a=$(capinfos -T -r -c "$p" | cut -f2); b=$(capinfos -T -r -c "$o" | cut -f2)
  echo "$n $a $b"; [ "$a" = "$b" ] || { echo "packet count differs for $n" >&2; exit 1; }
done
awk -F'\t' -v D="$KIT_DATA/repaired" 'BEGIN{OFS="\t"} NR==1{print; next}{$2=D"/"$1".pcap"; print}' "$KIT_EXP/captures.tsv" > "$KIT_EXP/captures-repaired.tsv"
