#!/usr/bin/env bash
# Post-hoc checks on the labelled packets, run only after scores.csv was final.
# Nothing here may feed back into the rules.
# Usage: posthoc.sh > posthoc.txt      (also writes $KIT_EXP/cut_frames.tsv)
set -eu
. "$(dirname "$0")/env.sh"
cd "$KIT_DATA/extracted"
split_of() { awk -F'\t' -v n="$1" '$1==n{print $9}' "$KIT_EXP/captures.tsv"; }

echo "Post-hoc checks on the execute parts, run after scores.csv was final (no rule was changed afterwards)."
echo "Commands: evidence/scripts/posthoc.sh"

s=$(split_of syn_dos)
echo
echo "== SYN DoS: every packet on tcp port 63453 in the execute part (src dst sport dport flags)"
tshark -n -r "syn_dos/SYN DoS_pcap.pcap" -Y "frame.number>=$s && tcp.port==63453" \
  -T fields -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport -e tcp.flags | sort | uniq -c | sort -rn
echo "== SYN DoS: SYN-only packets (tcp.flags==0x002) in the execute part, top destinations"
tshark -n -r "syn_dos/SYN DoS_pcap.pcap" -Y "frame.number>=$s && tcp.flags==0x002" \
  -T fields -e ip.dst -e tcp.dstport | awk '{print $1":"$2}' | sort | uniq -c | sort -rn | head -10

s=$(split_of fuzzing)
echo "== Fuzzing: attacker 192.168.100.222 -> camera in the execute part (proto udp.dport tcp.dport ip.mf frag_offset)"
tshark -n -r fuzzing/Fuzzing_pcap.pcapng -Y "frame.number>=$s && ip.src==192.168.100.222" \
  -T fields -e _ws.col.Protocol -e udp.dstport -e tcp.dstport -e ip.flags.mf -e ip.frag_offset | sort | uniq -c | sort -rn | head -8

s=$(split_of ssl_renegotiation)
echo "== SSL renegotiation: TCP packets from 192.168.3.11 in the execute part (dport/sport, hi = >=1024)"
tshark -n -r "ssl_renegotiation/SSL Renegotiation_pcap.pcap" -Y "frame.number>=$s && ip.src==192.168.3.11 && tcp" \
  -T fields -e tcp.dstport -e tcp.srcport | awk '{print ($1<1024?$1:"hi")"/"($2<1024?$2:"hi")}' | sort | uniq -c | sort -rn | head -5

# Metadata only (frame.len vs frame.cap_len), the same count looked at before the replays.
echo "== Frames cut to the 200-byte snap (frame.len > frame.cap_len), first 300000 packets per capture"
printf 'capture\tpkts\tcut\tcut_share\n' > "$KIT_EXP/cut_frames.tsv"
awk -F'\t' 'NR>1{print $1"\t"$2}' "$KIT_EXP/captures.tsv" | while IFS=$'\t' read -r name pcap; do
  tshark -n -r "$pcap" -c 300000 -T fields -e frame.len -e frame.cap_len \
    | awk -v n="$name" '{t++; if ($1 > $2) c++} END{printf "%s\t%d\t%d\t%.3f\n", n, t, c, (t ? c / t : 0)}'
done >> "$KIT_EXP/cut_frames.tsv"
cat "$KIT_EXP/cut_frames.tsv"
