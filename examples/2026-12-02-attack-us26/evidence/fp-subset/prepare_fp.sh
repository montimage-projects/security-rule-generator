#!/usr/bin/env bash
# Prepare the CSE-CIC-IDS2018 benign subset used for FPR/FTTAR (issue #91).
# Runs on a Linux host with python3, tshark/capinfos and network access to S3.
# Nothing produced here is committed: pcaps and packet tables stay under $ROOT.
#
#   ROOT=~/datasets/cic-ids2018-benign bash prepare_fp.sh [download|repair|verify|flows|all]
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=${ROOT:-$HOME/datasets/cic-ids2018-benign}
DAY=Wednesday-14-02-2018
PCAP=$ROOT/wed-14-02/pcap
WORK=$ROOT/wed-14-02/work
# Every department host capture in 172.31.64.0/24 and 172.31.65.0/24;
# no UCAP* (server-room) member, so not the brute-force victim 172.31.69.25.
SELECT='^pcap/cap(DESKTOP|EC2AMAZ|PC1|WIN)[^/]*-172\.31\.6[45]\.[0-9]+$'
# Wed-14-02 attackers/victim per the UNB attack table (private and public IPs).
ATTACK_IPS='172.31.70.4 18.221.219.4 172.31.70.6 13.58.98.64 172.31.69.25 18.217.21.148'
JOBS=${JOBS:-12}

download() {
  J=8 python3 "$HERE/zipget.py" "$DAY" "$PCAP" "$SELECT"
  # each file must match its archive hash, or its repaired hash on a re-run
  (cd "$PCAP" && sha256sum *.pcap | awk 'NR==FNR {ok[$1" "$2]=1; next}
     !(($1" "$2) in ok) {bad++; print "MISMATCH", $2} END {exit bad>0}' \
     <(cat "$HERE/SHA256SUMS.archive" "$HERE/SHA256SUMS.repaired") -)
}

repair() {    # 28 capDESKTOP-* members have broken pcap record headers in the
              # archive itself (CRC matches); pcapfix resyncs them in place.
  local d=$ROOT/wed-14-02
  docker run --rm -v "$d":/data ubuntu:24.04 bash -c '
    apt-get -qq update >/dev/null && apt-get -qq install -y pcapfix parallel >/dev/null 2>&1
    mkdir -p /data/fixed /data/fixlog
    fix() { b=$(basename $1); pcapfix -o /data/fixed/$b $1 > /data/fixlog/$b.log 2>&1
            echo "$b $(grep -c CORRECTED /data/fixlog/$b.log)"; }
    export -f fix
    ls /data/pcap/*.pcap | parallel -j 14 fix | sort > /data/fixlog/summary.txt
    chown -R '"$(id -u):$(id -g)"' /data'
  # pcapfix writes an output file only when it corrected something
  for f in "$d"/fixed/*.pcap; do [ -e "$f" ] && mv "$f" "$PCAP/"; done
  (cd "$PCAP" && sha256sum -c --quiet "$HERE/SHA256SUMS.repaired")
}

extract() {   # one pcap -> gz of "key<TAB>epoch" for IPv4/IPv6 TCP, UDP, ICMP
  local f=$1 out=$WORK/$(basename "$1").tsv.gz
  [ -s "$out" ] && return 0
  tshark -n -r "$f" -Y 'tcp or udp or icmp or icmpv6' -T fields -E separator='|' \
    -e frame.time_epoch -e ip.proto -e ipv6.nxt -e ip.src -e ip.dst -e ipv6.src -e ipv6.dst \
    -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport \
    -e icmp.type -e icmp.ident -e icmpv6.type -e icmpv6.echo.identifier 2>/dev/null |
  awk -F'|' '{
    split($2,P,","); split($4,S,","); split($5,D,",");   # outer header if tunnelled
    p=(P[1]!="")?P[1]:$3; s=(S[1]!="")?S[1]:$6; d=(D[1]!="")?D[1]:$7
    if ($8!="")       {a=$8;  b=$9}
    else if ($10!="") {a=$10; b=$11}
    else if ($12!="") {split($12,T,","); split($13,I,","); a=T[1]; b=I[1]; p=1}
    else              {split($14,T,","); split($15,I,","); a=T[1]; b=I[1]; p=58}
    printf "%s|%s|%s|%s|%s\t%s\n", p, s, d, a, b, $1 }' | gzip -1 > "$out.part"
  mv "$out.part" "$out"
}
export -f extract; export WORK

verify() {    # zero packets to/from the day's attackers or victim
  local expr; expr=$(printf 'ip.addr==%s or ' $ATTACK_IPS); expr=${expr% or }
  ls "$PCAP"/*.pcap | xargs -P "$JOBS" -I{} sh -c "tshark -n -r {} -Y '$expr' 2>/dev/null | wc -l" |
    awk '{n+=$1} END {print "packets_touching_attack_ips", n+0}'
}

flows() {
  mkdir -p "$WORK"
  ls "$PCAP"/*.pcap | xargs -P "$JOBS" -I{} bash -c 'extract {}'
  export LC_ALL=C
  zcat "$WORK"/*.tsv.gz | sort -S 8G -T "$WORK" -t$'\t' -k1,1 -k2,2n --parallel="$JOBS" |
    python3 "$HERE/flowcount.py" 120 600 | sed 's/^/uni_/'
  zcat "$WORK"/*.tsv.gz | python3 "$HERE/flowcount.py" --norm |
    sort -S 8G -T "$WORK" -t$'\t' -k1,1 -k2,2n --parallel="$JOBS" |
    python3 "$HERE/flowcount.py" 120 600 | sed 's/^/bi_/'
}

case ${1:-all} in
  download) download ;;
  repair)   repair ;;
  verify)   verify ;;
  flows)    flows ;;
  all)      download; repair; verify; flows ;;
esac
