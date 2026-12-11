#!/usr/bin/env bash
# usage: run.sh <id> ; writes results/<id>.gate.txt and results/<id>.neg.txt
. ~/experiments/attack-us26-b3/bin/env.sh
S=$SRG/skills/mmt-rule-generator/scripts; W4=$B3/rulegen/mmt-G4; cd $W4
export MMT_SEC_REPO=$W4/mmt-sec MMT_SEC=$W4/mmt-sec
L=$B3/labs/G4/attack-us26-b3-g4; BN=~/experiments/attack-us26-b2/refresh/traces/benign-noise
id=$1; rule=${RULE:-$(ls rules/$id.*.xml)}; tag=${TAG:-$id}
case $id in
433) A="scan/nmap-scan"; B="scan/scan-benign";;
434) A="scan/nmap-sweep"; B="scan/scan-benign";;
435) A="snmp/snmp-enum"; B="snmp/snmp-nms snmp/snmp-nms-public";;
436) A="ncexfil/nc-exfil"; B="ncexfil/http-8080";;
437) A="tftp/tftp-os-image tftp/tftp-os-upload"; B="tftp/tftp-config";;
438) A="ftp/ftp-c2-download ftp/ftp-lateral-download"; B="ftp/ftp-benign";;
439) A="ftp/ftp-lateral-upload"; B="ftp/ftp-benign";;
440) A="dns/dns-fastflux"; B="dns/dns-benign";;
441) A="ssh/ssh-hw-addition"; B="ssh/ssh-benign ssh/scp-benign";;
esac
args=(); attacks=()
for a in $A; do l=${a%%/*}; m=${a#*/}; args+=(--attack $L-$l/out/$m.pcap); attacks+=($m.pcap); done
for b in $B; do l=${b%%/*}; m=${b#*/}; args+=(--benign $L-$l/out/$m.pcap); done
mkdir -p results
prof=(--profiles rule-test); [ "$id" = 434 ] && prof=()
$S/test_rule.sh --rule $rule --id $id "${args[@]}" "${prof[@]}" > results/$tag.gate.txt 2>&1; echo "gate exit $?" >> results/$tag.gate.txt
# negatives: 8 benign-noise + every other trace under traces/ (all groups) except this rule's attack traces
neg=()
for p in $BN/*.pcap; do neg+=(--benign $p); done
while read -r p; do skip=0; for x in "${attacks[@]}"; do [ "$(basename $p)" = "$x" ] && skip=1; done; [ $skip = 0 ] && neg+=(--benign $p); done < <(find $B3/traces -name '*.pcap' | sort)
first=$(echo $A | awk '{print $1}'); l=${first%%/*}; m=${first#*/}
$S/test_rule.sh --rule $rule --id $id --attack $L-$l/out/$m.pcap "${neg[@]}" > results/$tag.neg.txt 2>&1; echo "neg exit $?" >> results/$tag.neg.txt
