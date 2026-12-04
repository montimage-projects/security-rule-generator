#!/usr/bin/env bash
# Host-tagging #96 MMT lab tests (lg-remote). Copies the cyberlab traces into ./pcap, runs test_rule.sh per rule id
# (detector and tag property of each file) on its attack/benign pair plus the attached default benign-noise
# scenarios, then check_tags.py on every trace (which frames a tag covers, bystanders untagged, expiry with a
# short TAG_SECS), the sensitivity mutations, and an all-rules matrix.
set -u
W=${W:-$HOME/experiments/host-tagging}
export MMT_SEC_REPO=${MMT_SEC_REPO:-$HOME/workspace/montimage/mmt-security-tii} MMT_DPI_DIR=${MMT_DPI_DIR:-$HOME/mmt-latest/dpi}
export LD_LIBRARY_PATH=$MMT_DPI_DIR/lib
S=$W/scripts            # skills/mmt-rule-generator/scripts of this branch
CT=$W/bundle/check_tags.py   # examples/2026-12-04-host-tagging/scripts/check_tags.py of this branch
SEC=$MMT_SEC_REPO
N=${N:-lab/benign-noise/out}   # the default benign set: the #95 benign-noise lab, linked or copied into ./lab
VG=${VG:-}               # VG=--valgrind for the memory-checked run
cd "$W"
mkdir -p pcap out logs frames
# 1. pcaps: the cyberlab lab captures, named <lab>.<trace>.pcap
for f in lab/arp-tag/out/*.pcap lab/mirai-tag/out/*.pcap; do
  l=$(basename "$(dirname "$(dirname "$f")")"); cp -f "$f" "pcap/$l.$(basename "$f")"
done
echo "### pcaps: frames, duration"
for f in pcap/*.pcap; do printf '%-34s %s\n' "$f" "$(capinfos -c -u "$f" | awk -F: '/Number|duration/{gsub(/^ +/,"",$2); printf "%s  ", $2}')"; done
t() { # id name attack-pcap benign-pcap [benign-noise scenarios attached...]
  local id=$1 x=xml/$2.xml a=$3 b=$4; shift 4
  local args=(--attack "pcap/$a.pcap" --benign "pcap/$b.pcap")
  for s in "$@"; do args+=(--benign "$N/$s.pcap"); done
  echo "### rule $id: test_rule.sh --rule $x --id $id ${args[*]} $VG"
  "$S/test_rule.sh" --rule "$x" --id "$id" "${args[@]}" $VG 2>&1 | grep -E '^(PASS|FAIL|NOTE|RESULT)|sample' | cut -c1-300
}
info() { # label id name pcap [VAR=value...]: alert count of one rule id on one pcap, outside the gate
  local label=$1 id=$2 x=xml/$3.xml p=$4; shift 4
  printf 'INFO %-24s rule %s %-24s %s\n' "$label" "$id" "$(basename "$p")" \
    "$(env "$@" "$S/test_rule.sh" --rule "$x" --id "$id" --benign "$p" 2>&1 | sed -n 's/^\(PASS\|FAIL\) benign *[^:]*: \([0-9]*\).*/\2 alert(s)/p')"
}
ALL="win-keepalive tls-retry-reset browser-cdn-burst dns rdp smb internet-scan"
NOSCAN="win-keepalive tls-retry-reset browser-cdn-burst dns rdp smb"
MAC=300.mac_tag_frame_binding IP=302.ip_tag_mirai_scan
# 2. gated runs. Attached scenarios per lab-traffic.md (decided before the first run): 300/301 binding (T1557.002):
#    all 7, as rule 296; 302/303 scanner fingerprint (T1046): internet-scan excluded (scans), reported in 3.
t 300 $MAC arp-tag.attack   arp-tag.benign   $ALL
t 301 $MAC arp-tag.attack   arp-tag.benign   $ALL
t 302 $IP  mirai-tag.attack mirai-tag.benign $NOSCAN
t 303 $IP  mirai-tag.attack mirai-tag.benign $NOSCAN
# 3. informational: the excluded scenario, and the binding detector learning on the first half of each scenario
#    (most scenario traces are shorter than the 8 s window, so 0 alerts above proves nothing for 300/301)
info excluded 302 $IP $N/internet-scan.pcap
info excluded 303 $IP $N/internet-scan.pcap
for s in $ALL; do
  n=$(capinfos -c -M "$N/$s.pcap" | awk -F: '/Number/{gsub(/ /,"",$2); print $2}'); h=$(( n / 2 ))
  for id in 300 301; do info "half-window pkts=$h" "$id" "$MAC" "$N/$s.pcap" MMT_SEC_MACTAG_LEARN_MODE=pkts "MMT_SEC_MACTAG_LEARN_PKTS=$h"; done
done
# 4. tag checks: both files loaded from ./rules, one standalone run per trace (and per TAG_SECS), then check_tags.py
#    recomputes from the trace which frames the tag must cover and compares with the tag alerts.
rm -rf rules; mkdir -p rules
for x in xml/*.xml; do id=$(basename "$x" | cut -d. -f1); "$SEC/compile_rule" "rules/$id.so" "$x" "-Werror" > "logs/compile.$id.log" 2>&1; done
run() { # label pcap-name [VAR=value...] -> out/<label>/
  local label=$1 name=$2 p=pcap/$2.pcap; shift 2
  rm -rf "out/$label"; mkdir -p "out/$label"
  env "$@" "$SEC/mmt_sec_standalone" -t "$p" -f "out/$label/" > "logs/run.$label.log" 2>&1 || echo "RUN FAIL $label"
  tshark -r "$p" -T fields -E separator=/t -e frame.number -e frame.time_epoch -e eth.src -e eth.dst -e ip.src -e ip.dst -e arp.opcode > "frames/$name.tsv"
}
ct() { # label pcap-name check_tags args...
  local label=$1 p=$2; shift 2
  echo "### check_tags $label: $*"
  python3 "$CT" --frames "frames/$p.tsv" --alerts "out/$label" "$@"
}
A=02:00:00:00:00:30; INF=198.51.100.226
MACARGS=(--detector 300 --tag 301 --key mac --host $A --bystander 02:00:00:00:00:40 --bystander 02:00:00:00:00:10)
IPARGS=(--detector 302 --tag 303 --key ip --host $INF --bystander 198.51.100.253 --bystander 198.51.100.225)
run arp-attack arp-tag.attack;                                ct arp-attack arp-tag.attack "${MACARGS[@]}" --ttl 300 --expect-detections
run arp-attack-ttl3 arp-tag.attack MMT_SEC_MACTAG_TAG_SECS=3; ct arp-attack-ttl3 arp-tag.attack "${MACARGS[@]}" --ttl 3 --expect-detections
run arp-benign arp-tag.benign;                                ct arp-benign arp-tag.benign "${MACARGS[@]}" --ttl 300
run mirai-attack mirai-tag.attack;                            ct mirai-attack mirai-tag.attack "${IPARGS[@]}" --ttl 300 --expect-detections
run mirai-attack-ttl3 mirai-tag.attack MMT_SEC_IPTAG_TAG_SECS=3; ct mirai-attack-ttl3 mirai-tag.attack "${IPARGS[@]}" --ttl 3 --expect-detections
run mirai-benign mirai-tag.benign;                            ct mirai-benign mirai-tag.benign "${IPARGS[@]}" --ttl 300
# 5. matrix: alerts per id, both files loaded, default settings
echo "### matrix (both rule files loaded, from ./rules): mmt_sec_standalone -t pcap/<p>.pcap -f out/<label>/"
printf '%-22s' run; for i in 300 301 302 303; do printf '%6s' $i; done; echo
for l in arp-attack arp-attack-ttl3 arp-benign mirai-attack mirai-attack-ttl3 mirai-benign; do
  printf '%-22s' "$l"; for i in 300 301 302 303; do printf '%6s' "$(cat out/$l/*.csv 2>/dev/null | awk -F, -v id=$i '$5==id' | wc -l)"; done; echo
done
# 6. sensitivity: each mutation must fail the check that proves its behaviour
mkdir -p mut
mu() { # out-name xml sed-script: write mut/<out-name>.xml, and say so when the edit matched nothing
  sed "$3" "xml/$2.xml" > "mut/$1.xml"; cmp -s "xml/$2.xml" "mut/$1.xml" && echo "MUTATION NOT APPLIED $1"
}
mu 300.no_guard   $MAC 's/now < s->expiry \&\& pkt_index > s->pkt_index/now < s->expiry \&\& pkt_index >= s->pkt_index/'
mu 300.no_set     $MAC '/if( [sd][rs][ct]_dev ) em_tag_set/d'
mu 300.no_expiry  $MAC 's/return now < s->expiry \&\& /return /'
mu 300.src_mac    $MAC 's/if( dst_dev ) em_tag_set( (const unsigned char \*) edst/if( dst_dev ) em_tag_set( (const unsigned char *) esrc/'
mu 302.tag_ip_dst $IP  's/em_tag_set( sa, /em_tag_set( d, /'
m() { # name xml pcap-name [VAR=value...] -- check_tags args
  local name=$1 x=$2 p=$3; shift 3
  local envs=(); while [ "$1" != "--" ]; do envs+=("$1"); shift; done; shift
  local d=mut/run.$name; rm -rf "$d"; mkdir -p "$d/rules" "$d/out"
  "$SEC/compile_rule" "$d/rules/m.so" "$x" "-Werror" > "$d/compile.log" 2>&1
  ( cd "$d" && env ${envs[@]+"${envs[@]}"} "$SEC/mmt_sec_standalone" -t "$W/pcap/$p.pcap" -f out/ > run.log 2>&1 )
  echo "### mutation $name ($x on $p)"
  python3 "$CT" --frames "frames/$p.tsv" --alerts "$d/out" "$@" | grep -E '^(FAIL|RESULT)'
}
m no-guard      mut/300.no_guard.xml      arp-tag.attack   -- "${MACARGS[@]}" --ttl 300 --expect-detections
m no-set        mut/300.no_set.xml        arp-tag.attack   -- "${MACARGS[@]}" --ttl 300 --expect-detections
m no-expiry     mut/300.no_expiry.xml     arp-tag.attack   MMT_SEC_MACTAG_TAG_SECS=3 -- "${MACARGS[@]}" --ttl 3 --expect-detections
m src-mac       mut/300.src_mac.xml       arp-tag.attack   -- "${MACARGS[@]}" --ttl 300 --expect-detections
m tag-ip-dst    mut/302.tag_ip_dst.xml    mirai-tag.attack -- "${IPARGS[@]}" --ttl 300 --expect-detections
