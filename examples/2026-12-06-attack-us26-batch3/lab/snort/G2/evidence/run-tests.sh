#!/bin/bash
# snort-G2 test driver (batch 3, #91). Runs test_rule.sh per rule, -k none default.
. ~/experiments/attack-us26-b3/bin/env.sh
S=$SRG/skills/snort-rule-generator/scripts
G=$B3/rulegen/snort-G2
T=$B3/traces
SM=$T/smtp-delivery; HT=$T/http-delivery
MS=$G/labs/snort-g2-smtp/out; MH=$G/labs/snort-g2-http/out
BN=~/experiments/attack-us26-b2/refresh/labs/benign-noise/out
BNARGS=""; for s in browser-cdn-burst dns internet-scan rdp smb tls-retry-reset tls-retry-reset-nat win-keepalive; do BNARGS="$BNARGS --benign $BN/$s.pcap"; done
SMTPB="--benign $SM/benign-mail.pcap --benign $MS/benign-hard.pcap"
HTTPB="--benign $HT/benign-browse.pcap --benign $MH/benign-hard.pcap"
EXTRA_ALL=""; for f in $SM/internal-phish $SM/phish-attachment $SM/email-enum $SM/email-bomb $MS/email-enum-long $HT/driveby-html-compiler $HT/driveby-exe-download $HT/webshell $HT/phish-link-download; do EXTRA_ALL="$EXTRA_ALL --extra $f.pcap"; done
run() { sid=$1; shift; f=$(ls $G/rules/$sid.*.rules); ev=$G/evidence/$sid; rm -rf $ev; mkdir -p $ev
  echo "===== $sid $(basename $f)"
  $S/test_rule.sh --rule $f --sid $sid "$@" $BNARGS $EXTRA_ALL --evidence $ev > $ev/test.log 2>&1; echo "exit $?" >> $ev/test.log
  grep -E "^(PASS|FAIL|NOTE|RESULT)|^exit" $ev/test.log | grep -vE "^PASS (prelint|provenance)" ; }
want=${1:-all}
[ $want = all -o $want = 1091450 ] && run 1091450 --attack $SM/internal-phish.pcap $SMTPB
[ $want = all -o $want = 1091455 ] && run 1091455 --attack $SM/phish-attachment.pcap $SMTPB
[ $want = all -o $want = 1091465 ] && run 1091465 --attack $SM/email-enum.pcap --attack $MS/email-enum-long.pcap $SMTPB
[ $want = all -o $want = 1091470 ] && run 1091470 --attack $SM/email-bomb.pcap $SMTPB
[ $want = all -o $want = 1091460 ] && run 1091460 --attack $HT/phish-link-download.pcap $HTTPB
[ $want = all -o $want = 1091475 ] && run 1091475 --attack $HT/driveby-html-compiler.pcap $HTTPB
[ $want = all -o $want = 1091480 ] && run 1091480 --attack $HT/driveby-exe-download.pcap $HTTPB
[ $want = all -o $want = 1091485 ] && run 1091485 --attack $HT/webshell.pcap $HTTPB
true
