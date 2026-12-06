#!/bin/bash
# Part A.3: T1187 rules (unchanged) on the forced-auth private->outside (wan-*) traces + old benign + benign-noise.
set -u
. ~/experiments/attack-us26-b2/bin/env.sh
W=~/experiments/attack-us26-b2/refresh/retest-fa-wan; mkdir -p $W/logs
BU=~/experiments/attack-us26-b2/harness/srg/examples/2026-12-05-attack-us26-batch2
L=~/experiments/attack-us26-b2/refresh/labs; FA=$L/forced-auth/out; BN=$L/benign-noise/out
SN=$SRG/skills/snort-rule-generator/scripts; SU=$SRG/skills/suricata-rule-generator/scripts
chmod o+r $FA/*.pcap $FA/profiles/*/* 2>/dev/null
bn(){ for s in win-keepalive tls-retry-reset browser-cdn-burst dns rdp internet-scan tls-retry-reset-nat; do printf -- '--benign %s ' $BN/$s.pcap; done; }
B="--benign $FA/wan-benign.pcap --benign $FA/benign.pcap $(bn)"
X="--extra $BN/smb.pcap"
mmt(){ tag=$1; shift; ( cd $W && mmt-test-rule --rule $BU/mmt-rules/362.ntlm_capture_server_fixed_challenge.xml --id 362 "$@" > logs/$tag.log 2>&1; echo "$tag rc=$? $(grep RESULT logs/$tag.log | tail -1)" ); }
sn(){ tag=$1; shift; $SN/test_rule.sh --rule $BU/rules/1091335.T1187-Forced_Authentication-SMB1.rules --sid 1091335 "$@" --evidence $W/ev/$tag > $W/logs/$tag.log 2>&1; echo "$tag rc=$? $(grep RESULT $W/logs/$tag.log | tail -1)"; }
su(){ tag=$1; sid=$2; f=$3; shift 3; $SU/test_rule.sh --rule $BU/rules-suricata/$f --sid $sid "$@" --evidence $W/ev/$tag > $W/logs/$tag.log 2>&1; echo "$tag rc=$? $(grep RESULT $W/logs/$tag.log | tail -1)"; }
mkdir -p $W/ev
(
mmt mmt-362-wan --attack $FA/wan-stock-challenge.pcap --attack $FA/wan-fixed-challenge.pcap --attack $FA/wan-fixed-challenge-smb1.pcap $B
mmt mmt-362-info-random --benign $FA/wan-random-challenge.pcap --benign $BN/smb.pcap
mmt mmt-362-wan-profiles --attack $FA/wan-stock-challenge.pcap --attack $FA/wan-fixed-challenge.pcap --attack $FA/wan-fixed-challenge-smb1.pcap --benign $FA/wan-benign.pcap --profiles rule-test
) > $W/mmt.txt 2>&1 &
(
sn snort-1091335-wan --attack $FA/wan-stock-challenge.pcap --attack $FA/wan-fixed-challenge.pcap --attack $FA/wan-fixed-challenge-smb1.pcap $B --extra $FA/wan-random-challenge.pcap $X
sn snort-1091335-wan-profiles --attack $FA/wan-stock-challenge.pcap --attack $FA/wan-fixed-challenge.pcap --attack $FA/wan-fixed-challenge-smb1.pcap --benign $FA/wan-benign.pcap --profiles rule-test
) > $W/snort.txt 2>&1 &
(
su suricata-1092380-wan 1092380 1092380.T1187-Forced_Authentication-SMB2.rules --attack $FA/wan-stock-challenge.pcap --attack $FA/wan-fixed-challenge.pcap --attack $FA/wan-random-challenge.pcap $B --extra $FA/wan-fixed-challenge-smb1.pcap $X
su suricata-1092381-wan 1092381 1092381.T1187-Forced_Authentication-SMB1.rules --attack $FA/wan-fixed-challenge-smb1.pcap $B --extra $FA/wan-stock-challenge.pcap --extra $FA/wan-fixed-challenge.pcap --extra $FA/wan-random-challenge.pcap $X
su suricata-1092380-wan-profiles 1092380 1092380.T1187-Forced_Authentication-SMB2.rules --attack $FA/wan-stock-challenge.pcap --attack $FA/wan-fixed-challenge.pcap --attack $FA/wan-random-challenge.pcap --benign $FA/wan-benign.pcap --profiles rule-test
su suricata-1092381-wan-profiles 1092381 1092381.T1187-Forced_Authentication-SMB1.rules --attack $FA/wan-fixed-challenge-smb1.pcap --benign $FA/wan-benign.pcap --profiles rule-test
) > $W/suricata.txt 2>&1 &
wait
cat $W/mmt.txt $W/snort.txt $W/suricata.txt
