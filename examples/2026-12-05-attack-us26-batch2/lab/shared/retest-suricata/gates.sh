#!/usr/bin/env bash
# Formal suricata-rule-generator test_rule.sh gates for the 2026-12-06 Linux-only refresh (issue #91 batch 2).
set -u
. ~/experiments/attack-us26-b2/bin/env.sh
S=$SRG/skills/suricata-rule-generator/scripts
CL=$CYBERLAB_DIR/skills/cyberlab/scripts
W=~/experiments/attack-us26-b2/refresh/retest-suricata
L=~/experiments/attack-us26-b2/refresh/labs            # refresh labs (cyberlab out/ with verify.json + profiles)
G=~/experiments/attack-us26-b2/rulegen/suricata-G3/repo/labs   # G3 original labs (read only)
G1L=~/experiments/attack-us26-b2/rulegen/suricata-G1/repo/labs # G1 original labs (read only)
P=$W/rules-pertest; RV=$W/rules-rev
SA=$L/samba-ad/out; FA=$L/forced-auth/out; LO=$L/loic/out; BN=$L/benign-noise/out
bn_all() { for s in win-keepalive tls-retry-reset browser-cdn-burst dns rdp smb internet-scan tls-retry-reset-nat; do printf -- '--benign %s ' $BN/$s.pcap; done; }
bn_smb() { for s in win-keepalive tls-retry-reset browser-cdn-burst dns rdp internet-scan tls-retry-reset-nat; do printf -- '--benign %s ' $BN/$s.pcap; done; printf -- '--extra %s ' $BN/smb.pcap; }
t() { local name=$1 rule=$2 sid=$3; shift 3; mkdir -p $W/evidence; "$S/test_rule.sh" --rule "$rule" --sid "$sid" "$@" --evidence "$W/evidence/$name" > $W/evidence/$name.out 2>&1; echo "$name exit $? $(grep RESULT $W/evidence/$name.out | tail -1)"; }
export -f t; export S CL W
SAB="--benign $SA/benign.pcap"
jobs=(
# --- step 1: targeted re-test on real traffic + benign (lab benign + other samba-ad modes + default benign set)
"t 1092360-real $P/1092360.drsuapi_getncchanges_dcsync.rules 1092360 --attack $SA/dcsync.pcap $SAB --benign $SA/psexec.pcap --benign $SA/qwinsta.pcap --benign $SA/trust-discovery.pcap --benign $SA/share-removal.pcap --extra $SA/dcsync-nopriv.pcap $(bn_all)"
"t 1092350-real $P/1092350.svcctl_remote_create_service.rules 1092350 --attack $SA/psexec.pcap $SAB --benign $SA/dcsync.pcap --benign $SA/dcsync-nopriv.pcap --benign $SA/qwinsta.pcap --benign $SA/trust-discovery.pcap --benign $SA/share-removal.pcap $(bn_smb)"
"t 1092351-real $P/1092351.psexec_psexesvc_smb_name.rules 1092351 --attack $SA/psexec.pcap $SAB --benign $SA/dcsync.pcap --benign $SA/dcsync-nopriv.pcap --benign $SA/qwinsta.pcap --benign $SA/trust-discovery.pcap --benign $SA/share-removal.pcap $(bn_smb)"
"t 1092371-rev1-real $P/1092371.tsts_lsm_session_enumeration.rules 1092371 --attack $SA/qwinsta.pcap $SAB --benign $SA/dcsync.pcap --benign $SA/psexec.pcap --benign $SA/trust-discovery.pcap --benign $SA/share-removal.pcap $(bn_smb)"
"t 1092370-real $P/1092370.tsts_legacy_winstation_enumerate.rules 1092370 --attack $G/t1033-qwinsta/out/attack-legacy.pcap --benign $G/t1033-qwinsta/out/benign.pcap $SAB --benign $SA/qwinsta.pcap --benign $SA/dcsync.pcap --benign $SA/psexec.pcap --benign $SA/trust-discovery.pcap --benign $SA/share-removal.pcap $(bn_smb)"
"t 1092390-real $P/1092390.ldap_trusted_domain_search.rules 1092390 --attack $SA/trust-discovery.pcap $SAB --benign $SA/dcsync.pcap --benign $SA/psexec.pcap --benign $SA/qwinsta.pcap --benign $SA/share-removal.pcap --benign $SA/dcsync-nopriv.pcap $(bn_all)"
"t 1092380-real $P/1092380.smb2_ntlm_auth_to_external.rules 1092380 --attack $FA/fixed-challenge.pcap --benign $FA/benign.pcap --extra $FA/random-challenge.pcap --extra $FA/fixed-challenge-smb1.pcap $(bn_smb)"
"t 1092381-real $P/1092381.smb1_ntlm_auth_to_external.rules 1092381 --attack $FA/fixed-challenge-smb1.pcap --benign $FA/benign.pcap --extra $FA/random-challenge.pcap --extra $FA/fixed-challenge.pcap $(bn_smb)"
"t 1092380-orig+newbenign $P/1092380.smb2_ntlm_auth_to_external.rules 1092380 --attack $G/t1187-forced-auth/out/attack-smb2.pcap --benign $G/t1187-forced-auth/out/benign-smb2.pcap --benign $FA/benign.pcap --extra $FA/fixed-challenge.pcap --extra $FA/fixed-challenge-smb1.pcap --extra $FA/random-challenge.pcap $(bn_smb) --var HOME_NET=[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16] --var EXTERNAL_NET=any"
"t 1092381-orig+newbenign $P/1092381.smb1_ntlm_auth_to_external.rules 1092381 --attack $G/t1187-forced-auth/out/attack-smb1.pcap --benign $G/t1187-forced-auth/out/benign-smb1.pcap --benign $FA/benign.pcap --extra $FA/fixed-challenge.pcap --extra $FA/fixed-challenge-smb1.pcap --extra $FA/random-challenge.pcap $(bn_smb) --var HOME_NET=[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16] --var EXTERNAL_NET=any"
"t 1092102-real $P/1092102.T1498.001-Network_Denial_of_Service-UDP1.rules 1092102 --attack $LO/udp.pcap --benign $LO/benign.pcap --extra $LO/tcp.pcap --extra $LO/http.pcap $(bn_all)"
"t 1092103-real $P/1092103.T1498.001-Network_Denial_of_Service-UDP2.rules 1092103 --attack $LO/udp.pcap --benign $LO/benign.pcap --extra $LO/tcp.pcap --extra $LO/http.pcap $(bn_all)"
# --- revised rule: full test (original G3 lab traces + new traces + default benign set)
"t 1092371-rev2-full $RV/1092371.tsts_lsm_session_enumeration.rules 1092371 --attack $SA/qwinsta.pcap --attack $G/t1033-qwinsta/out/attack-lsm.pcap $SAB --benign $SA/dcsync.pcap --benign $SA/dcsync-nopriv.pcap --benign $SA/psexec.pcap --benign $SA/trust-discovery.pcap --benign $SA/share-removal.pcap --benign $G/t1033-qwinsta/out/benign.pcap --benign $G/t1033-qwinsta/out/attack-legacy.pcap --benign $G/t1569-psexec/out/attack.pcap --benign $G/t1569-psexec/out/benign.pcap $(bn_smb) --var HOME_NET=[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16] --var EXTERNAL_NET=any"
"t 1092371-rev2-full-defaultvars $RV/1092371.tsts_lsm_session_enumeration.rules 1092371 --attack $SA/qwinsta.pcap --attack $G/t1033-qwinsta/out/attack-lsm.pcap $SAB --benign $SA/dcsync.pcap --benign $SA/dcsync-nopriv.pcap --benign $SA/psexec.pcap --benign $SA/trust-discovery.pcap --benign $SA/share-removal.pcap --benign $G/t1033-qwinsta/out/benign.pcap --benign $G/t1033-qwinsta/out/attack-legacy.pcap --benign $G/t1569-psexec/out/attack.pcap --benign $G/t1569-psexec/out/benign.pcap $(bn_smb)"
# --- capture profiles (lab traces only: benign-noise has no profiled copies)
"t 1092360-prof $P/1092360.drsuapi_getncchanges_dcsync.rules 1092360 --attack $SA/dcsync.pcap $SAB --profiles rule-test"
"t 1092350-prof $P/1092350.svcctl_remote_create_service.rules 1092350 --attack $SA/psexec.pcap $SAB --profiles rule-test"
"t 1092351-prof $P/1092351.psexec_psexesvc_smb_name.rules 1092351 --attack $SA/psexec.pcap $SAB --profiles rule-test"
"t 1092390-prof $P/1092390.ldap_trusted_domain_search.rules 1092390 --attack $SA/trust-discovery.pcap $SAB --profiles rule-test"
"t 1092102-prof $P/1092102.T1498.001-Network_Denial_of_Service-UDP1.rules 1092102 --attack $LO/udp.pcap --benign $LO/benign.pcap --profiles rule-test"
"t 1092103-prof $P/1092103.T1498.001-Network_Denial_of_Service-UDP2.rules 1092103 --attack $LO/udp.pcap --benign $LO/benign.pcap --profiles rule-test"
"t 1092371-rev2-prof $RV/1092371.tsts_lsm_session_enumeration.rules 1092371 --attack $SA/qwinsta.pcap --attack $G/t1033-qwinsta/out/attack-lsm.pcap $SAB --benign $G/t1033-qwinsta/out/benign.pcap --benign $G/t1033-qwinsta/out/attack-legacy.pcap --profiles rule-test"
)
rm -rf $W/evidence; printf '%s\0' "${jobs[@]}" | xargs -0 -P 3 -I{} bash -c '{}' | sort | tee $W/gates.txt
