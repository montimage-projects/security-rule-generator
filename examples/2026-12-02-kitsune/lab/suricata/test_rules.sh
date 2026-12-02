#!/usr/bin/env bash
# Lint and replay the Kitsune Suricata rules on the lab traces (lg-remote).
# Usage: test_rules.sh <rules-dir> <pcaps-dir> <out-dir>
set -u
RD="$1"; PD="$2"; OD="$3"; mkdir -p "$OD"
S=~/workspace/montimage-projects/security-rule-generator-kitsune/skills/suricata-rule-generator/scripts
$S/suricata.sh info
echo "### lint"
for f in "$RD"/*.rules; do printf '%-45s ' "$(basename "$f")"; $S/suricata.sh lint --rules "$f" > "$OD/lint-$(basename "$f").log" 2>&1 && echo "lint PASS" || { echo "lint FAIL"; tail -5 "$OD/lint-$(basename "$f").log"; }; done
echo "### per-rule replay (rule file alone, own attack and benign trace)"
trace_of() { case "$1" in 1000001|1000021) echo os_scan;; 1000002) echo fuzzing;; 1000006) echo ssdp_flood;; 1000007) echo syn_dos;; 1000008) echo ssl_reneg;; 1000009) echo mirai_brute;; 1000010) echo mirai_scan;; esac; }
for f in "$RD"/1*.rules; do sid=$(basename "$f" | cut -d. -f1); t=$(trace_of "$sid")
  for role in attack benign; do o="$OD/rule-$sid-$role"; rm -rf "$o"
    $S/suricata.sh replay --rules "$f" --pcap "$PD/$t-$role.pcap" --out "$o" > "$o.log" 2>&1 || echo "replay FAIL $sid $role"
    echo "RESULT sid=$sid trace=$t-$role.pcap alerts=$($S/suricata.sh count --alerts "$o/eve.json" --sid "$sid")"
  done; done
echo "### matrix (kitsune.rules on every trace): gid:sid count"
for p in "$PD"/*.pcap; do o="$OD/matrix-$(basename "$p" .pcap)"; rm -rf "$o"
  $S/suricata.sh replay --rules "$RD/kitsune.rules" --pcap "$p" --out "$o" > "$o.log" 2>&1 || echo "replay FAIL $p"
  echo "MATRIX $(basename "$p"): $($S/suricata.sh count --alerts "$o/eve.json" | tr '\n' ' ')"
done
