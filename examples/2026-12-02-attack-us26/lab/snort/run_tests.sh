#!/usr/bin/env bash
# Re-run the Snort 3 checks of this bundle on a Linux host with Docker (never on macOS).
# Usage (from examples/2026-12-02-attack-us26):  S=<repo>/skills/snort-rule-generator/scripts bash lab/snort/run_tests.sh
# Lints each rule and the combined set, runs test_rule.sh per rule on the cyberlab lab captures in lab/snort/traces/,
# then replays all 20 rules on every trace (cross-fire). Outputs go to ${OUT:-/tmp/attack-us26-snort-results}.
set -u
: "${S:?set S to skills/snort-rule-generator/scripts}"
OUT=${OUT:-/tmp/attack-us26-snort-results}; mkdir -p "$OUT"
T=lab/snort/traces
$S/snort.sh info
cat rules/1091*.rules > "$OUT/attack-us26.rules"
$S/snort.sh lint --rules "$OUT/attack-us26.rules" --log "$OUT/lint-all.log" >/dev/null 2>&1 && echo "LINT-OK combined" || echo "LINT-FAIL combined"
t() { local sid=$1; shift; local f; f=$(ls rules/$sid.*.rules); $S/test_rule.sh --rule "$f" --sid "$sid" "$@" --evidence "$OUT/evidence-$sid" | tail -1 | sed "s/^/$sid /"; }
NSD=$T/1091001.network_service_discovery; SQ=$T/1091010.dvwa_sqli; WA=$T/1091020.dvwa_web_attacks
A16=$T/1091030.ares_c2; A17=$T/1091030.ares_c2-v2017; LH=$T/1091050.loic_http_flood; LT=$T/1091052.loic_tcp_flood
for s in 1091001 1091002 1091003; do t $s --attack $NSD/attack.pcap --benign $NSD/benign.pcap; done
t 1091010 --attack $SQ/attack.pcap --attack $SQ/attack-manual.pcap --benign $SQ/benign.pcap
t 1091011 --attack $SQ/attack-manual.pcap --benign $SQ/benign.pcap
t 1091012 --attack $SQ/attack.pcap --benign $SQ/attack-manual.pcap --benign $SQ/benign.pcap
t 1091013 --attack $SQ/attack.pcap --attack $SQ/attack-manual.pcap --benign $SQ/benign.pcap
t 1091020 --attack $WA/attack-xss.pcap --benign $WA/benign.pcap --benign $SQ/benign.pcap
t 1091021 --attack $WA/attack-xss.pcap --benign $WA/benign.pcap --benign $SQ/benign.pcap
t 1091022 --attack $WA/attack-cmdi.pcap --benign $WA/benign.pcap --benign $SQ/benign.pcap
t 1091023 --attack $WA/attack-lfi.pcap --benign $WA/benign.pcap --benign $SQ/benign.pcap
t 1091024 --attack $WA/attack-brute.pcap --benign $WA/benign.pcap --benign $SQ/benign.pcap
t 1091030 --attack $A16/attack.pcap --attack $A17/attack.pcap --benign $A16/benign.pcap --benign $A17/benign.pcap
t 1091031 --attack $A16/attack.pcap --benign $A16/benign.pcap --benign $A17/benign.pcap
t 1091032 --attack $A17/attack.pcap --benign $A17/benign.pcap --benign $A16/benign.pcap
t 1091033 --attack $A16/attack.pcap --attack $A17/attack.pcap --benign $A16/benign.pcap --benign $A17/benign.pcap
t 1091050 --attack $LH/attack.pcap --attack $LH/attack-v2010.pcap --benign $LH/benign.pcap
t 1091051 --attack $LH/attack.pcap --attack $LH/attack-v2010.pcap --benign $LH/benign.pcap
t 1091052 --attack $LT/attack.pcap --benign $LT/attack-custom.pcap --benign $LT/benign.pcap
t 1091053 --attack $LT/attack.pcap --attack $LT/attack-custom.pcap --benign $LT/benign.pcap --benign $LH/benign.pcap
for p in $T/*/*.pcap; do
  n=$(basename $(dirname $p))__$(basename $p .pcap)
  $S/snort.sh replay --rules "$OUT/attack-us26.rules" --pcap $p --out "$OUT/replay/$n" >/dev/null 2>&1 || echo "REPLAY-FAIL $n"
  echo "== $n"; $S/snort.sh count --alerts "$OUT/replay/$n/alert_json.txt"
done
