#!/usr/bin/env bash
# Step-5 threshold candidates, run on lg-remote: each candidate is the kept rule with its window/threshold macros
# changed by sed, tested with test_rule.sh on the same attack pcaps and all three benign pcaps.
set -u
W=$HOME/experiments/cic-ids2017-rulegen/mmt
export MMT_SEC_REPO=$HOME/workspace/montimage/mmt-security-tii MMT_DPI_DIR=$HOME/mmt-latest/dpi
export LD_LIBRARY_PATH=$MMT_DPI_DIR/lib
S=$W/skills/mmt-rule-generator/scripts
cd "$W"; mkdir -p cand
BEN="--benign pcap/285.dvwa_web_attacks.benign.pcap --benign pcap/288.meterpreter_session.benign.pcap --benign pcap/292.internal_scan.benign.pcap"
c() { # label id xml prefix need win attack-stems...
  local label=$1 id=$2 x=$3 pre=$4 need=$5 win=$6; shift 6
  local out=cand/$label.xml args=()
  sed -e "s/#define ${pre}_NEED [0-9]*/#define ${pre}_NEED $need/" -e "s/#define ${pre}_WIN [0-9]*/#define ${pre}_WIN $win/" "xml/$x" > "$out"
  for s in "$@"; do args+=(--attack "pcap/$s.pcap"); done
  local res; res=$("$S/test_rule.sh" --rule "$out" --id "$id" "${args[@]}" $BEN 2>&1)
  printf '%-34s %s  %s\n' "$label" "$(echo "$res" | grep -E '^(PASS|FAIL) +(attack|benign)' | sed -E 's/^(PASS|FAIL) +(attack|benign) +([^:]*): ([0-9]+) alert.*/\2 \3=\4/' | tr '\n' ' ')" "$(echo "$res" | grep '^RESULT')"
}
B="285.dvwa_web_attacks.attack-brute 285.dvwa_web_attacks.attack-brute-slow"
c 285.A.10_in_60s   285 285.http_login_bruteforce.xml BF 10 60  $B
c 285.B.20_in_300s  285 285.http_login_bruteforce.xml BF 20 300 $B
c 285.C.10_in_300s  285 285.http_login_bruteforce.xml BF 10 300 $B
c 285.D.3_in_300s   285 285.http_login_bruteforce.xml BF 3 300  $B
c 292.A.20ports_5s  292 292.internal_tcp_port_scan.xml VS 20 5  292.internal_scan.attack
c 292.B.10ports_3s  292 292.internal_tcp_port_scan.xml VS 10 3  292.internal_scan.attack
c 292.C.150ports_5s 292 292.internal_tcp_port_scan.xml VS 150 5 292.internal_scan.attack
c 293.A.10hosts_10s 293 293.internal_scan_reset_sweep.xml RS 10 10 292.internal_scan.attack
c 293.B.5hosts_10s  293 293.internal_scan_reset_sweep.xml RS 5 10  292.internal_scan.attack
c 293.C.2hosts_10s  293 293.internal_scan_reset_sweep.xml RS 2 10  292.internal_scan.attack
c 294.A.30addr_5s   294 294.arp_sweep.xml AS 30 5  292.internal_scan.attack
c 294.B.5addr_5s    294 294.arp_sweep.xml AS 5 5   292.internal_scan.attack
c 294.C.300addr_5s  294 294.arp_sweep.xml AS 300 5 292.internal_scan.attack
