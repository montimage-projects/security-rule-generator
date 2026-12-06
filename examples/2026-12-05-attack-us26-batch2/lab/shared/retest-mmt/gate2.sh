set -u
. ~/experiments/attack-us26-b2/bin/env.sh
W=~/experiments/attack-us26-b2/refresh/retest-mmt; cd $W
L=~/experiments/attack-us26-b2/refresh/labs; SA=$L/samba-ad/out
t() { id=$1; atk=$2; ben=$3; r=$(ls rules/$id.*.xml); mmt-test-rule --rule $r --id $id --attack $atk --benign $ben --profiles rule-test > logs/gate/$id.$(basename $atk .pcap).profiles.log 2>&1; echo "$id $(basename $atk) rc=$? $(grep -E '^(PASS|FAIL) attack' logs/gate/$id.$(basename $atk .pcap).profiles.log | head -1)"; }
t 360 $SA/dcsync.pcap $SA/benign.pcap
t 367 $SA/trust-discovery.pcap $SA/benign.pcap
t 368 $SA/psexec.pcap $SA/benign.pcap
t 369 $SA/psexec.pcap $SA/benign.pcap
t 321 $L/loic/out/udp.pcap $L/loic/out/benign.pcap
t 320 $L/loic/out/udp.pcap $L/loic/out/benign.pcap
for f in logs/gate/*.profiles.log; do echo "## $f"; grep -E "^(FAIL|NOTE)|RESULT" $f; done
