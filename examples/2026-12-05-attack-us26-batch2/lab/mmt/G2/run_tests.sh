#!/usr/bin/env bash
# Issue #91 batch 2, writer mmt-G2: every MMT test of rules 340-356, run on the DGX (dgx-spark-remote) from
# ~/experiments/attack-us26-b2/rulegen/mmt-G2 (rules/ = mmt-rules/ of the bundle, labs/ = lab/mmt/G2/labs/).
# MMT runs only inside attack-us26-b2/mmt:1.2.20 through the shim (env.sh); one container at a time.
set -u
W=$HOME/experiments/attack-us26-b2/rulegen/mmt-G2
. $HOME/experiments/attack-us26-b2/bin/env.sh
cd "$W"
IMG=attack-us26-b2/mmt:1.2.20
# 1. XML well-formedness (xmllint from the MMT image; not on the host)
docker run --rm --network none -v "$W/rules:/x:ro" $IMG sh -c 'for f in /x/*.xml; do xmllint --noout "$f" && echo "XMLLINT OK $(basename $f)"; done'
# 2. test_rule.sh per rule (sanity, compile -Werror, lint, rule_info, runtime, attack >= 1 alert, every benign 0 alerts)
L=labs
t() { # id name "attack pcaps" "benign pcaps"
  local id=$1 name=$2 args=()
  for a in $3; do args+=(--attack "$L/$a"); done
  for b in $4; do args+=(--benign "$L/$b"); done
  echo "### rule $id: mmt-test-rule --rule rules/$id.$name.xml --id $id ${args[*]} ${EXTRA:-}"
  mmt-test-rule --rule rules/$id.$name.xml --id $id "${args[@]}" ${EXTRA:-} 2>&1 | grep -E '^(PASS|FAIL|NOTE|RESULT)' | grep -vE '^PASS (sanity|lint|info)' | cut -c1-200
}
FT=mmt-g2-340-ftp-exfil/out; IC=mmt-g2-341-icmp-exfil/out; DC=mmt-g2-342-dnscat2/out; KN=mmt-g2-345-knockd/out
TV=mmt-g2-346-teamviewer/out; DH=mmt-g2-349-dhcp-spoof/out; DF=mmt-g2-351-dnschef/out; SS=mmt-g2-352-ssh-2200/out
NM=mmt-g2-353-nmap-vuln/out; WS=mmt-g2-355-web-dirscan/out
run_all() {
  t 340 ftp_caldera_exfil_stor   "$FT/attack.pcap"                       "$FT/benign.pcap"
  t 341 icmp_echo_exfil_payload  "$IC/attack.pcap"                       "$IC/benign.pcap $IC/attack-xfill.pcap"
  t 342 dnscat2_tag_query        "$DC/tag.pcap"                          "$DC/benign.pcap"
  t 343 dns_hex_tunnel_queries   "$DC/domain.pcap"                       "$DC/benign.pcap"
  t 345 port_knock_then_connect  "$KN/attack.pcap"                       "$KN/benign.pcap"
  t 346 teamviewer_tcp           "$TV/tv-tcp.pcap"                       "$TV/benign.pcap"
  t 347 teamviewer_udp           "$TV/tv-udp.pcap"                       "$TV/benign.pcap"
  t 348 teamviewer_dns_lookup    "$TV/tv-tcp.pcap $TV/tv-udp.pcap"       "$TV/benign.pcap"
  t 349 dhcp_starvation          "$DH/starvation.pcap $DH/rogue.pcap"    "$DH/benign.pcap"
  t 350 dhcp_rogue_server        "$DH/rogue.pcap"                        "$DH/benign.pcap $DH/starvation.pcap"
  t 351 dnschef_spoofed_answer   "$DF/attack.pcap"                       "$DF/benign.pcap"
  t 352 ssh_non_standard_port    "$SS/attack.pcap"                       "$SS/benign.pcap"
  t 353 nmap_probe_strings       "$NM/attack.pcap"                       "$NM/benign.pcap"
  t 354 vuln_scan_port_discovery "$NM/attack.pcap"                       "$NM/benign.pcap"
  t 355 http_404_burst           "$WS/dirb.pcap $WS/gobuster.pcap"       "$WS/benign.pcap"
  t 356 gobuster_user_agent      "$WS/gobuster.pcap"                     "$WS/benign.pcap $WS/dirb.pcap"
}
echo "=== main run"
run_all
# 2b. capture profiles: cyberlab's checksum-bad and pcapng copies of every lab trace (test_rule.sh --profiles rule-test)
eval "$($SRG/skills/mmt-rule-generator/scripts/cyberlab_deps.sh acquire --session mmt-G2 --repo $SRG 2>/dev/null)"
echo "=== capture profiles run (cyberlab $CL)"
EXTRA="--profiles rule-test --cyberlab $CL" run_all
# 3. matrix: this writer's rules (340-356) compiled into ./matrix/rules and loaded together, one mmt_sec_standalone run per pcap
mkdir -p matrix/rules matrix/out matrix/logs; rm -f matrix/rules/*.so
for x in rules/3[45][0-9].*.xml; do id=$(basename $x | cut -d. -f1); $MMT_SEC_REPO/compile_rule matrix/rules/$id.so $x -Werror > matrix/logs/compile.$id.log 2>&1 || echo "COMPILE FAIL $id"; done
ids=$(ls rules/3[45][0-9].*.xml | xargs -n1 basename | cut -d. -f1 | tr '\n' ' ')
echo "### matrix (all rules loaded): cd matrix && mmt_sec_standalone -t <pcap> -f out/<name>/"
printf '%-40s' pcap; for i in $ids; do printf '%5s' $i; done; echo
for p in $(ls $L/*/out/*.pcap | sort); do
  n=$(echo $p | cut -d/ -f2 | sed 's/^mmt-g2-//').$(basename $p .pcap)
  rm -rf matrix/out/$n; mkdir -p matrix/out/$n
  ( cd matrix && $MMT_SEC_REPO/mmt_sec_standalone -t ../$p -f out/$n/ > logs/run.$n.log 2>&1 ) || echo "RUN FAIL $n"
  printf '%-40s' "$n"; for i in $ids; do printf '%5s' "$(cat matrix/out/$n/*.csv 2>/dev/null | awk -F, -v id=$i '$5==id' | wc -l)"; done; echo
done
