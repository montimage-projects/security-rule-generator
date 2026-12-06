#!/bin/bash
# sid 1092382 (T1187 fixed NTLM server challenge): test_rule.sh gates on the lab traces. Checksum mode none (suricata.sh default).
set -u
. ~/experiments/attack-us26-b2/bin/env.sh
W=~/experiments/attack-us26-b2/refresh/retest-1092382; mkdir -p $W/logs $W/ev
S=$SRG/skills/suricata-rule-generator/scripts
RULE=$W/rules-tested/1092382.ntlm_fixed_server_challenge.rules
L=~/experiments/attack-us26-b2/refresh/labs; FA=$L/forced-auth/out; SA=$L/samba-ad/out; BN=$L/benign-noise/out; LO=$L/loic/out
G=~/experiments/attack-us26-b2/harness/srg/examples/2026-12-05-attack-us26-batch2/lab/suricata
SG3=~/experiments/attack-us26-b2/rulegen/snort-G3/repo/labs
M=~/experiments/attack-us26-b2/harness/srg/examples/2026-12-05-attack-us26-batch2/lab/mmt/G3/pcap
ATT="--attack $FA/fixed-challenge.pcap --attack $FA/fixed-challenge-smb1.pcap --attack $FA/wan-stock-challenge.pcap --attack $FA/wan-fixed-challenge.pcap --attack $FA/wan-fixed-challenge-smb1.pcap"
ATT_G3="--attack $SG3/1091335.ntlm_static_challenge/out/attack-smb2.pcap --attack $SG3/1091335.ntlm_static_challenge/out/attack-smb1.pcap"
BFA="--benign $FA/benign.pcap --benign $FA/wan-benign.pcap --benign $FA/random-challenge.pcap --benign $FA/wan-random-challenge.pcap"
BSA=""; for m in benign dcsync dcsync-nopriv psexec qwinsta trust-discovery share-removal; do BSA="$BSA --benign $SA/$m.pcap"; done
BBN=""; for s in win-keepalive tls-retry-reset browser-cdn-burst dns rdp internet-scan tls-retry-reset-nat smb; do BBN="$BBN --benign $BN/$s.pcap"; done
BLO="--benign $LO/benign.pcap"
BG=""; for f in $G/G2/labs/*/out/benign*.pcap $G/G2/labs/*/out/lookalike*.pcap $G/G3/labs/*/out/benign*.pcap; do BG="$BG --benign $f"; done
BSMB=""; for f in $G/G3/labs/t1003-dcsync/out/attack.pcap $G/G3/labs/t1033-qwinsta/out/attack-*.pcap $G/G3/labs/t1187-forced-auth/out/attack-*.pcap $G/G3/labs/t1210-eternalblue/out/attack-*.pcap $G/G3/labs/t1569-psexec/out/attack.pcap $SG3/smb-benign.samba/out/benign-smb*.pcap; do BSMB="$BSMB --benign $f"; done
EXTRA="--extra $M/362.forced_auth.attack.pcap --extra $M/362.forced_auth.benign.pcap --extra $M/realtools.benign.pcap --extra $LO/udp.pcap --extra $LO/tcp.pcap --extra $LO/http.pcap"
t(){ tag=$1; shift; $S/test_rule.sh --rule $RULE --sid 1092382 "$@" --evidence $W/ev/$tag > $W/logs/$tag.log 2>&1; echo "$tag rc=$? $(grep RESULT $W/logs/$tag.log | tail -1)"; }
$S/suricata.sh info
$S/suricata.sh lint --rules $RULE
t 1092382-full $ATT $ATT_G3 $BFA $BSA $BBN $BLO $BG $BSMB $EXTRA
t 1092382-prof $ATT $BFA --profiles rule-test
t 1092382-prof-g3 $ATT_G3 --benign $SG3/smb-benign.samba/out/benign-smb2.pcap --benign $SG3/smb-benign.samba/out/benign-smb1.pcap --profiles rule-test
