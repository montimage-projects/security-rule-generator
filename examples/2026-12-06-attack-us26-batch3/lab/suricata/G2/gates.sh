#!/bin/bash
. ~/experiments/attack-us26-b3/bin/env.sh; S=$SRG/skills/suricata-rule-generator/scripts
G=~/experiments/attack-us26-b3/rulegen/suricata-G2; cd $G; mkdir -p per-rule evidence
T=~/experiments/attack-us26-b3/traces; SM=$T/smtp-delivery; HT=$T/http-delivery
BN=~/experiments/attack-us26-b2/refresh/labs/benign-noise/out; X=$G/labs
NOISE="--benign $BN/browser-cdn-burst.pcap --benign $BN/dns.pcap --benign $BN/internet-scan.pcap --benign $BN/rdp.pcap --benign $BN/smb.pcap --benign $BN/tls-retry-reset.pcap --benign $BN/tls-retry-reset-nat.pcap --benign $BN/win-keepalive.pcap"
B2=~/experiments/attack-us26-b2/refresh/labs
EXTRA=""; for p in $B2/samba-ad/out/*.pcap $B2/forced-auth/out/*.pcap $B2/loic/out/*.pcap; do [ -f $p ] && EXTRA="$EXTRA --extra $p"; done
split() { # sid file -> per-rule file
  out=per-rule/$1.$(basename $2 .rules | cut -d. -f2-).rules
  { grep '^#' $2; grep "sid:$1;" $2; } > $out; echo $out; }
SMTPALL="$SM/benign-mail.pcap $SM/email-bomb.pcap $SM/email-enum.pcap $SM/internal-phish.pcap $SM/phish-attachment.pcap $X/smtp-benign2/out/benign-lookalike.pcap"
HTTPALL="$HT/benign-browse.pcap $HT/driveby-exe-download.pcap $HT/driveby-html-compiler.pcap $HT/phish-link-download.pcap $HT/webshell.pcap $X/http-benign2/out/benign-lookalike.pcap"
run() { # sid rulefile attackpcap group(smtp|http) [crossfire-extras...]
  sid=$1; rf=$(split $1 $2); att=$3; grp=$4; shift 4; xf=" $* "
  ben=""; ex=""
  all=$SMTPALL; [ $grp = http ] && all=$HTTPALL
  for p in $all; do [ $p = $att ] && continue; case "$xf" in *" $(basename $p .pcap) "*) ex="$ex --extra $p";; *) ben="$ben --benign $p";; esac; done
  echo "######## $sid $rf"
  $S/test_rule.sh --rule $rf --sid $sid --attack $att $ben $NOISE $ex $EXTRA --min-alerts 1 --evidence evidence/test-$sid 2>&1 | grep -E '^(PASS|FAIL|NOTE) (rule|lint|attack|benign|runtime)|^RESULT|FAIL' | sed 's/^/  /' | grep -v 'PASS runtime'
}
R=rules-tested
run 1092450 $R/1092450.*.rules $SM/internal-phish.pcap smtp
run 1092455 $R/1092455.*.rules $SM/phish-attachment.pcap smtp
run 1092460 $R/1092460.*.rules $HT/phish-link-download.pcap http
run 1092465 $R/1092465.*.rules $SM/email-enum.pcap smtp
run 1092470 $R/1092470.*.rules $SM/email-bomb.pcap smtp
run 1092475 $R/1092475.*.rules $HT/driveby-html-compiler.pcap http
run 1092476 $R/1092475.*.rules $HT/driveby-html-compiler.pcap http
run 1092480 $R/1092480.*.rules $HT/driveby-exe-download.pcap http phish-link-download
run 1092485 $R/1092485.*.rules $HT/webshell.pcap http
run 1092486 $R/1092485.*.rules $HT/webshell.pcap http
run 1092487 $R/1092485.*.rules $HT/webshell.pcap http
