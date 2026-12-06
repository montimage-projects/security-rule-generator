#!/bin/bash
. ~/experiments/attack-us26-b3/bin/env.sh; S=$SRG/skills/snort-rule-generator/scripts; G=$B3/rulegen/snort-G2; T=$B3/rulegen/snort-G2/profcopy
while read sid a b; do ev=$G/evidence/$sid-profiles; rm -rf $ev; echo "== $sid"
 $S/test_rule.sh --rule $(ls $G/rules/$sid.*.rules) --sid $sid --attack $T/$a.pcap --benign $T/$b.pcap --profiles rule-test --evidence $ev > $ev.log 2>&1; echo "exit $?"
 grep -E "profile|RESULT|attack|benign" $ev.log | grep -vE "^PASS profile-provenance|^PASS (runtime)"
done <<EOF
1091450 smtp-delivery/out/internal-phish smtp-delivery/out/benign-mail
1091455 smtp-delivery/out/phish-attachment smtp-delivery/out/benign-mail
1091465 smtp-delivery/out/email-enum smtp-delivery/out/benign-mail
1091470 smtp-delivery/out/email-bomb smtp-delivery/out/benign-mail
1091460 http-delivery/out/phish-link-download http-delivery/out/benign-browse
1091475 http-delivery/out/driveby-html-compiler http-delivery/out/benign-browse
1091480 http-delivery/out/driveby-exe-download http-delivery/out/benign-browse
1091485 http-delivery/out/webshell http-delivery/out/benign-browse
EOF
