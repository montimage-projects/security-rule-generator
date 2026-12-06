#!/bin/bash
set -u
. ~/experiments/attack-us26-b2/bin/env.sh
W=/home/montimage/experiments/attack-us26-b2/refresh/retest-snort; S=$SRG/skills/snort-rule-generator/scripts
RL=~/experiments/attack-us26-b2/refresh/labs; G3=~/experiments/attack-us26-b2/rulegen/snort-G3/repo/labs
SA=$RL/samba-ad/out; FA=$RL/forced-auth/out; LO=$RL/loic/out; BN=$RL/benign-noise/out
mkdir -p $W/tests
bn(){ ex="$1"; for s in win-keepalive tls-retry-reset browser-cdn-burst dns rdp smb internet-scan tls-retry-reset-nat; do if echo " $ex " | grep -q " $s "; then echo --extra $BN/$s.pcap; else echo --benign $BN/$s.pcap; fi; done; }
g3bn(){ ex="$1"; for s in win-keepalive tls-retry-reset browser-cdn-burst dns rdp smb internet-scan tls-retry-reset-nat; do if echo " $ex " | grep -q " $s "; then echo --extra $G3/benign-noise/out/$s.pcap; else echo --benign $G3/benign-noise/out/$s.pcap; fi; done; }
t(){ tag=$1; sid=$2; shift 2; f=$(ls $W/${RD:-rules-work}/$sid.*.rules); $S/test_rule.sh --rule $f --sid $sid "$@" --evidence $W/tests/$tag > $W/tests/$tag.txt 2>&1; echo "$tag rc=$? $(tail -1 $W/tests/$tag.txt)"; }
ONLY=${ONLY:-}
run(){ [ -n "$ONLY" ] && ! echo " $ONLY " | grep -q " $1 " && return; t "$@"; }
SAX="--extra $SA/psexec.pcap --extra $SA/qwinsta.pcap --extra $SA/trust-discovery.pcap --extra $SA/share-removal.pcap --extra $SA/dcsync.pcap --extra $SA/dcsync-nopriv.pcap"
run 1091301-refresh 1091301 --attack $SA/dcsync.pcap --benign $SA/benign.pcap --benign $FA/benign.pcap --extra $SA/dcsync-nopriv.pcap --extra $SA/psexec.pcap --extra $SA/qwinsta.pcap --extra $SA/trust-discovery.pcap --extra $SA/share-removal.pcap $(bn "")
run 1091305-refresh 1091305 --attack $G3/1091305.tsts_session_enum/out/attack-legacy.pcap --benign $SA/benign.pcap --benign $FA/benign.pcap $SAX $(bn "smb")
RD=rules-rev1 run 1091306-rev1-refresh 1091306 --attack $SA/qwinsta.pcap --benign $SA/benign.pcap --benign $FA/benign.pcap   # before: rev 1, expected RESULT FAIL
run 1091306-rev2-refresh 1091306 --attack $SA/qwinsta.pcap --benign $SA/benign.pcap --benign $FA/benign.pcap $(bn "smb")
run 1091306-rev2-full 1091306 --attack $G3/1091305.tsts_session_enum/out/attack-lsm.pcap --attack $SA/qwinsta.pcap --benign $G3/1091305.tsts_session_enum/out/benign.pcap --benign $G3/smb-benign.samba/out/benign-smb2.pcap --benign $G3/smb-benign.samba/out/benign-smb1.pcap --benign $SA/benign.pcap --benign $FA/benign.pcap --extra $G3/1091305.tsts_session_enum/out/attack-legacy.pcap $SAX --extra $FA/fixed-challenge.pcap --extra $FA/fixed-challenge-smb1.pcap --extra $FA/random-challenge.pcap $(g3bn "smb") $(bn "smb")
run 1091310-refresh 1091310 --attack $SA/psexec.pcap --benign $SA/benign.pcap --benign $FA/benign.pcap --extra $SA/qwinsta.pcap --extra $SA/share-removal.pcap --extra $SA/dcsync.pcap $(bn "smb")
run 1091311-refresh 1091311 --attack $SA/psexec.pcap --benign $SA/benign.pcap --benign $FA/benign.pcap --extra $SA/qwinsta.pcap --extra $SA/share-removal.pcap --extra $SA/dcsync.pcap $(bn "smb")
run 1091335-refresh 1091335 --attack $FA/fixed-challenge.pcap --attack $FA/fixed-challenge-smb1.pcap --benign $FA/benign.pcap --benign $SA/benign.pcap --extra $FA/random-challenge.pcap $SAX $(bn "smb")
run 1091340-refresh 1091340 --attack $SA/trust-discovery.pcap --benign $SA/benign.pcap $(bn "")
run 1091102-refresh 1091102 --attack $LO/udp.pcap --benign $LO/benign.pcap --extra $LO/tcp.pcap --extra $LO/http.pcap $(bn "")
# capture profiles (checksum-bad, pcapng) on the refresh lab traces that have them (benign-noise has none)
P="--profiles rule-test"
run 1091301-profiles 1091301 --attack $SA/dcsync.pcap --benign $SA/benign.pcap $P
run 1091306-profiles 1091306 --attack $SA/qwinsta.pcap --benign $SA/benign.pcap $P
run 1091310-profiles 1091310 --attack $SA/psexec.pcap --benign $SA/benign.pcap $P
run 1091311-profiles 1091311 --attack $SA/psexec.pcap --benign $SA/benign.pcap $P
run 1091335-profiles 1091335 --attack $FA/fixed-challenge.pcap --attack $FA/fixed-challenge-smb1.pcap --benign $FA/benign.pcap $P
run 1091340-profiles 1091340 --attack $SA/trust-discovery.pcap --benign $SA/benign.pcap $P
run 1091102-profiles 1091102 --attack $LO/udp.pcap --benign $LO/benign.pcap $P
echo GATESDONE
