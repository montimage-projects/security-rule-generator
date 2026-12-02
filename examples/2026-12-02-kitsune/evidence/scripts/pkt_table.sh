#!/usr/bin/env bash
# One row per packet, in capture order: the keys the scorer joins alerts on.
# Usage: pkt_table.sh <name> <pcap>   ->  $KIT_EXP/pkts/<name>.tsv.gz
# Columns: idx ts eth_src eth_dst ip_src ip_dst proto sport dport arp_sip arp_tip
set -euo pipefail
. "$(dirname "$0")/env.sh"
name="$1"; p="$2"; out="$KIT_EXP/pkts/$name.tsv.gz"
mkdir -p "$KIT_EXP/pkts"
tshark -n -r "$p" -T fields -E occurrence=f -E separator=/t \
  -e frame.number -e frame.time_epoch -e eth.src -e eth.dst -e ip.src -e ip.dst -e ip.proto \
  -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4 \
  -e wlan.sa -e wlan.da \
 | awk -F'\t' 'BEGIN{OFS="\t"}{es=$3; ed=$4; if(es==""){es=$14; ed=$15}
     sp=$8; dp=$9; if(sp==""){sp=$10; dp=$11}
     print $1,$2,es,ed,$5,$6,$7,sp,dp,$12,$13}' | gzip -1 > "$out.tmp"
mv "$out.tmp" "$out"
echo "pkt_table $name rows=$(zcat "$out" | wc -l)"
