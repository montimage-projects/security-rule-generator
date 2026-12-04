#!/usr/bin/env bash
# Learn-then-detect #95 MMT lab tests (lg-remote). Copies the cyberlab traces into ./pcap, runs test_rule.sh per rule
# on its attack/benign pair plus the attached default benign-noise scenarios, then the informational runs (excluded
# scenarios, learn-on-first-half scenario runs, packet-count window, blind rule 257) and an all-rules matrix.
set -u
W=${W:-$HOME/experiments/learn-then-detect}
export MMT_SEC_REPO=${MMT_SEC_REPO:-$HOME/workspace/montimage/mmt-security-tii} MMT_DPI_DIR=${MMT_DPI_DIR:-$HOME/mmt-latest/dpi}
export LD_LIBRARY_PATH=$MMT_DPI_DIR/lib
S=$W/scripts            # skills/mmt-rule-generator/scripts of this branch
SEC=$MMT_SEC_REPO
VG=${VG:-}               # VG=--valgrind for the memory-checked run
cd "$W"
mkdir -p pcap rules out logs
# 1. pcaps: the cyberlab lab captures, named <lab>.<trace>.pcap; benign-noise scenarios stay in lab/benign-noise/out
for f in lab/arp-binding-baseline/out/*.pcap lab/multi-client-baseline/out/*.pcap lab/new-peer/out/*.pcap; do
  l=$(basename "$(dirname "$(dirname "$f")")"); cp -f "$f" "pcap/$l.$(basename "$f")"
done
N=lab/benign-noise/out
echo "### pcaps: frames, duration"
for f in pcap/*.pcap $N/*.pcap; do printf '%-58s %s\n' "$f" "$(capinfos -c -u "$f" | awk -F: '/Number|duration/{gsub(/^ +/,"",$2); printf "%s  ", $2}')"; done
t() { # id name attack-pcap benign-pcap [benign-noise scenarios attached...]
  local id=$1 x=xml/$1.$2.xml a=$3 b=$4; shift 4
  local args=(--attack "pcap/$a.pcap" --benign "pcap/$b.pcap")
  for s in "$@"; do args+=(--benign "$N/$s.pcap"); done
  echo "### rule $id: test_rule.sh --rule $x --id $id ${args[*]} $VG"
  "$S/test_rule.sh" --rule "$x" --id "$id" "${args[@]}" $VG 2>&1 | grep -E '^(PASS|FAIL|NOTE|RESULT)|sample' | cut -c1-300
}
info() { # label id name pcap [VAR=value...]: alert count of one rule on one pcap, outside the gate
  local label=$1 id=$2 x=xml/$2.$3.xml p=$4; shift 4
  printf 'INFO %-24s rule %s %-24s %s\n' "$label" "$id" "$(basename "$p")" \
    "$(env "$@" "$S/test_rule.sh" --rule "$x" --id "$id" --benign "$p" 2>&1 | sed -n 's/^\(PASS\|FAIL\) benign *[^:]*: \([0-9]*\).*/\2 alert(s)/p')"
}
ALL="win-keepalive tls-retry-reset browser-cdn-burst dns rdp smb internet-scan"
# 2. gated runs, default window (8 s). Attached scenarios per lab-traffic.md (decided before the first run):
#    295/296 binding (T1557.002): all 7; 297 new peer: internet-scan excluded (scans);
#    298 new port (T1046): internet-scan and tls-retry-reset excluded (both rows name T1046 / port scans);
#    299 rate (T1499.002): browser-cdn-burst excluded (connection rates).
t 295 ip_mac_binding_arp   arp-binding-baseline.attack   arp-binding-baseline.benign   $ALL
t 296 ip_mac_binding_frame arp-binding-baseline.attack   arp-binding-baseline.benign   $ALL
t 297 new_peer             new-peer.new-peer             new-peer.new-peer-benign      win-keepalive tls-retry-reset browser-cdn-burst dns rdp smb
t 298 new_port             multi-client-baseline.new-port multi-client-baseline.new-port-benign win-keepalive browser-cdn-burst dns rdp smb
t 299 host_rate_baseline   multi-client-baseline.rate-spike multi-client-baseline.rate-spike-benign win-keepalive tls-retry-reset dns rdp smb internet-scan
# 3. informational: excluded scenarios, default window
info excluded 297 new_peer $N/internet-scan.pcap
info excluded 298 new_port $N/internet-scan.pcap
info excluded 298 new_port $N/tls-retry-reset.pcap
info excluded 299 host_rate_baseline $N/browser-cdn-burst.pcap
# 4. informational: every scenario shorter than the 8 s window never leaves learning, so its 0 above proves nothing.
#    Learn on the first half of each scenario's packets, detect on the second half (LEARN_MODE=pkts).
for s in $ALL; do
  n=$(capinfos -c -M "$N/$s.pcap" | awk -F: '/Number/{gsub(/ /,"",$2); print $2}'); h=$(( n / 2 ))
  for r in 295.ip_mac_binding_arp 296.ip_mac_binding_frame 297.new_peer 298.new_port 299.host_rate_baseline; do
    id=${r%%.*}; nm=${r#*.}
    case $id in 295) tp=ARPBIND;; 296) tp=IPMAC;; 297) tp=NEWPEER;; 298) tp=NEWPORT;; 299) tp=HOSTRATE;; esac
    info "half-window pkts=$h" "$id" "$nm" "$N/$s.pcap" "MMT_SEC_${tp}_LEARN_MODE=pkts" "MMT_SEC_${tp}_LEARN_PKTS=$h"
  done
done
# 5. packet-count window (LEARN_MODE=pkts): the deviation still alerts and the benign twin stays silent.
#    LEARN_PKTS covers each lab's 8 s lead-in: ARP lab 60 packets (deviation at packet 100+), HTTP labs 200 (400+).
MMT_SEC_ARPBIND_LEARN_MODE=pkts MMT_SEC_ARPBIND_LEARN_PKTS=60 t 295 ip_mac_binding_arp arp-binding-baseline.attack arp-binding-baseline.benign
MMT_SEC_IPMAC_LEARN_MODE=pkts MMT_SEC_IPMAC_LEARN_PKTS=60 t 296 ip_mac_binding_frame arp-binding-baseline.attack arp-binding-baseline.benign
MMT_SEC_NEWPEER_LEARN_MODE=pkts MMT_SEC_NEWPEER_LEARN_PKTS=200 t 297 new_peer new-peer.new-peer new-peer.new-peer-benign
MMT_SEC_NEWPORT_LEARN_MODE=pkts MMT_SEC_NEWPORT_LEARN_PKTS=200 t 298 new_port multi-client-baseline.new-port multi-client-baseline.new-port-benign
MMT_SEC_HOSTRATE_LEARN_MODE=pkts MMT_SEC_HOSTRATE_LEARN_PKTS=200 t 299 host_rate_baseline multi-client-baseline.rate-spike multi-client-baseline.rate-spike-benign
# 6. existing-rule comparison: the blind Kitsune rule 257 (no baseline) on the same ARP pair
echo "### blind rule 257 (examples/2026-12-02-kitsune) on the arp-binding-baseline pair"
"$S/test_rule.sh" --rule xml-compare/257.arp_mitm_poisoning.xml --id 257 --attack pcap/arp-binding-baseline.attack.pcap \
  --benign pcap/arp-binding-baseline.benign.pcap 2>&1 | grep -E '^(PASS|FAIL) (attack|benign)|^RESULT' | cut -c1-200
# 7. matrix: the five rules loaded together from ./rules, one standalone run per lab pcap, default window
echo "### matrix (lab pcaps, all five rules): cd $W && $SEC/mmt_sec_standalone -t pcap/<p>.pcap -f out/<p>/"
rm -f rules/*.so
for x in xml/*.xml; do id=$(basename "$x" | cut -d. -f1); "$SEC/compile_rule" "rules/$id.so" "$x" "-Werror" > "logs/compile.$id.log" 2>&1; done
ids="295 296 297 298 299"
printf '%-50s' pcap; for i in $ids; do printf '%6s' $i; done; echo
for p in pcap/*.pcap; do
  n=$(basename "$p" .pcap); rm -rf "out/$n"; mkdir -p "out/$n"
  "$SEC/mmt_sec_standalone" -t "$p" -f "out/$n/" > "logs/run.$n.log" 2>&1 || echo "RUN FAIL $n"
  printf '%-50s' "$n"
  for i in $ids; do printf '%6s' "$(cat out/$n/*.csv 2>/dev/null | awk -F, -v id=$i '$5==id' | wc -l)"; done; echo
done
