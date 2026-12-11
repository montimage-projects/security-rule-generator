#!/bin/bash
. ~/experiments/attack-us26-b3/bin/env.sh
cd ~/experiments/attack-us26-b3/rulegen/mmt-G1
rule=$1; id=$2; shift 2
atk=(); for a in "$@"; do atk+=(--attack "$a"); done
T=$B3/traces; B2=~/experiments/attack-us26-b2/refresh/traces; L=~/experiments/attack-us26-b3/rulegen/mmt-G1/lab-samba-ad/out
ben=()
for f in $B2/benign-noise/*.pcap $T/samba-ad/*.pcap $T/caldera-http/*.pcap $B2/samba-ad/*.pcap $B2/forced-auth/benign.pcap $B2/forced-auth/fixed-challenge.pcap $L/*.pcap $T/http-delivery/*.pcap $T/smtp-delivery/*.pcap $EXTRA_BENIGN; do
  [ -f "$f" ] || continue
  skip=0; for a in "$@"; do [ "$(readlink -f $a)" = "$(readlink -f $f)" ] && skip=1; done
  [ $skip = 1 ] || ben+=(--benign "$f")
done
mmt-test-rule --rule "$rule" --id "$id" "${atk[@]}" "${ben[@]}" $EXTRA_ARGS 2>&1
