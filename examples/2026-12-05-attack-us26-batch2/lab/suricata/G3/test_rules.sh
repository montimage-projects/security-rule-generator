#!/usr/bin/env bash
# Reproduce the suricata-G3 tests on a Linux Docker host (the DGX run used this exact sequence).
# Usage: W=<work dir holding repo/ and work/> bash test_rules.sh
# Needs: the security-rule-generator checkout (S = skills/suricata-rule-generator/scripts) and a cyberlab checkout (CL = skills/cyberlab/scripts).
set -u
. "$W/work/paths.env"          # WORK, R (scratch rules repo: rules/<sid>.<name>.rules, labs/<lab>/), S, CL
V=(--var 'HOME_NET=[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]' --var EXTERNAL_NET=any)   # the #91 harness values
L=$R/labs
t() { local sid=$1; shift; "$S/test_rule.sh" --rule "$(ls $R/rules/$sid.*.rules)" --sid "$sid" "$@" "${V[@]}" --evidence "$WORK/evidence/$sid-final" --profiles rule-test --cyberlab "$CL"; echo "sid $sid exit $?"; }
t 1092301 --attack $L/t1586-hydra/out/attack.pcap --benign $L/t1586-hydra/out/benign.pcap --benign $L/t1176-extension/out/benign.pcap --benign $L/t1176-extension/out/attack.pcap --benign $L/t1204-wget/out/benign.pcap
t 1092302 --attack $L/t1586-hydra/out/attack.pcap --benign $L/t1586-hydra/out/benign.pcap --benign $L/t1176-extension/out/benign.pcap --benign $L/t1176-extension/out/attack.pcap --benign $L/t1204-wget/out/benign.pcap
t 1092310 --attack $L/t1176-extension/out/attack.pcap --benign $L/t1176-extension/out/benign.pcap --benign $L/t1586-hydra/out/benign.pcap --benign $L/t1586-hydra/out/attack.pcap --benign $L/t1204-wget/out/benign.pcap
t 1092311 --attack $L/t1176-extension/out/attack.pcap --benign $L/t1176-extension/out/benign.pcap --benign $L/t1586-hydra/out/benign.pcap --benign $L/t1586-hydra/out/attack.pcap --benign $L/t1204-wget/out/benign.pcap
t 1092312 --attack $L/t1176-extension/out/attack.pcap --benign $L/t1176-extension/out/benign.pcap --benign $L/t1586-hydra/out/benign.pcap --benign $L/t1586-hydra/out/attack.pcap --benign $L/t1204-wget/out/benign.pcap
t 1092320 --attack $L/t1204-wget/out/attack.pcap --benign $L/t1204-wget/out/benign.pcap --benign $L/t1586-hydra/out/benign.pcap --benign $L/t1176-extension/out/benign.pcap --benign $L/t1176-extension/out/attack.pcap
t 1092330 --attack $L/t1210-ftp/out/attack-vsftpd.pcap --benign $L/t1210-ftp/out/benign.pcap --benign $L/t1210-ftp/out/attack-proftpd.pcap --benign $L/t1210-ftp/out/attack-modcopy.pcap
t 1092331 --attack $L/t1210-ftp/out/attack-proftpd.pcap --benign $L/t1210-ftp/out/benign.pcap --benign $L/t1210-ftp/out/attack-vsftpd.pcap --benign $L/t1210-ftp/out/attack-modcopy.pcap
t 1092332 --attack $L/t1210-ftp/out/attack-modcopy.pcap --benign $L/t1210-ftp/out/benign.pcap --benign $L/t1210-ftp/out/attack-vsftpd.pcap --benign $L/t1210-ftp/out/attack-proftpd.pcap
t 1092340 --attack $L/t1210-eternalblue/out/attack-exploit.pcap --benign $L/t1210-eternalblue/out/benign.pcap --benign $L/t1210-eternalblue/out/attack-check.pcap --benign $L/t1187-forced-auth/out/benign-smb1.pcap
t 1092341 --attack $L/t1210-eternalblue/out/attack-check.pcap --benign $L/t1210-eternalblue/out/benign.pcap --benign $L/t1210-eternalblue/out/attack-exploit.pcap --benign $L/t1187-forced-auth/out/benign-smb1.pcap
t 1092342 --attack $L/t1210-eternalblue/out/attack-check.pcap --benign $L/t1210-eternalblue/out/benign.pcap --benign $L/t1210-eternalblue/out/attack-exploit.pcap --benign $L/t1187-forced-auth/out/benign-smb1.pcap
t 1092350 --attack $L/t1569-psexec/out/attack.pcap --benign $L/t1569-psexec/out/benign.pcap --benign $L/t1033-qwinsta/out/benign.pcap --benign $L/t1187-forced-auth/out/benign-smb2.pcap
t 1092351 --attack $L/t1569-psexec/out/attack.pcap --benign $L/t1569-psexec/out/benign.pcap --benign $L/t1033-qwinsta/out/benign.pcap --benign $L/t1187-forced-auth/out/benign-smb2.pcap
t 1092360 --attack $L/t1003-dcsync/out/attack.pcap --benign $L/t1003-dcsync/out/benign.pcap --benign $L/t1033-qwinsta/out/benign.pcap --benign $L/t1569-psexec/out/attack.pcap
t 1092370 --attack $L/t1033-qwinsta/out/attack-legacy.pcap --benign $L/t1033-qwinsta/out/benign.pcap --benign $L/t1033-qwinsta/out/attack-lsm.pcap --benign $L/t1569-psexec/out/attack.pcap --benign $L/t1569-psexec/out/benign.pcap
t 1092371 --attack $L/t1033-qwinsta/out/attack-lsm.pcap --benign $L/t1033-qwinsta/out/benign.pcap --benign $L/t1033-qwinsta/out/attack-legacy.pcap --benign $L/t1569-psexec/out/attack.pcap --benign $L/t1569-psexec/out/benign.pcap
t 1092380 --attack $L/t1187-forced-auth/out/attack-smb2.pcap --benign $L/t1187-forced-auth/out/benign-smb2.pcap --benign $L/t1187-forced-auth/out/benign-smb1.pcap --benign $L/t1187-forced-auth/out/attack-smb1.pcap --benign $L/t1569-psexec/out/attack.pcap --benign $L/t1033-qwinsta/out/benign.pcap
t 1092381 --attack $L/t1187-forced-auth/out/attack-smb1.pcap --benign $L/t1187-forced-auth/out/benign-smb1.pcap --benign $L/t1187-forced-auth/out/benign-smb2.pcap --benign $L/t1187-forced-auth/out/attack-smb2.pcap --benign $L/t1210-eternalblue/out/benign.pcap --benign $L/t1210-eternalblue/out/attack-check.pcap
t 1092390 --attack $L/t1482-trustdisc/out/attack.pcap --benign $L/t1482-trustdisc/out/benign.pcap
# all rules together: lint and the cross-rule matrix on every lab trace
mkdir -p $WORK/matrix/run; chmod o+rwx $WORK/matrix $WORK/matrix/run; cat $R/rules/*.rules > $WORK/matrix/all-suricata.rules; chmod o+r $WORK/matrix/all-suricata.rules
"$S/suricata.sh" lint --rules $WORK/matrix/all-suricata.rules "${V[@]}"
"$S/suricata.sh" lint --rules $WORK/matrix/all-suricata.rules          # default HOME_NET=any, as the #91 harness replays our rules
# matrix replays use the default vars (HOME_NET=any), as the #91 harness does for our rules
for p in $L/*/out/*.pcap; do o=$WORK/matrix/run/$(basename $(dirname $(dirname $p)))/$(basename $p .pcap); mkdir -p $o; chmod -R o+rwX $WORK/matrix/run
  "$S/suricata.sh" replay --rules $WORK/matrix/all-suricata.rules --pcap $p --out $o >/dev/null; echo "$p: $("$S/suricata.sh" count --alerts $o/eve.json | tr '\n' ' ')"; done
