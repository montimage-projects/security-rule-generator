#!/usr/bin/env bash
# Rerun the Snort 3 checks of this bundle (issue #90, CIC-IDS2017 Thursday web attacks + infiltration) on a Linux
# host with Docker. Usage: S=<skills/snort-rule-generator/scripts> lab/snort/run_tests.sh [<dir with the 4 Meterpreter attack pcaps>]
# Needs the cyberlab sidecars next to each pcap (they are in traces/<lab>/). Snort runs only in the skill's container.
set -u
B="$(cd "$(dirname "$0")/../.." && pwd)"          # examples/2026-12-03-cic-ids2017
T="$B/lab/snort/traces"; RULES="$B/rules"; OUT="${TMPDIR:-/tmp}/cic-ids2017-snort-$$"; MET="${1:-}"
: "${S:?set S to skills/snort-rule-generator/scripts}"
mkdir -p "$OUT"; rc=0
"$S/snort.sh" info
"$S/snort.sh" lint --rules "$RULES" || rc=1
run() { # sid name attacks... -- benigns...
  local sid=$1 name=$2; shift 2; local args=() mode=--attack
  for p in "$@"; do [ "$p" = -- ] && { mode=--benign; continue; }; [ -f "$p" ] || { echo "SKIP $sid: missing $p"; return; }; args+=("$mode" "$p"); done
  "$S/test_rule.sh" --rule "$RULES/$sid.$name.rules" --sid "$sid" "${args[@]}" --evidence "$OUT/$sid" | tail -1 | sed "s/^/$sid /" || rc=1
}
BF=$T/1093001.dvwa_brute_force; X=$T/1093010.dvwa_xss; Q=$T/1093020.dvwa_sqli; N=$T/1093030.internal_scan; M=$T/1093040.meterpreter_stage
run 1093001 web_login_brute_force_get $BF/attack.pcap -- $BF/benign.pcap $Q/benign.pcap
run 1093002 web_login_brute_force_post $BF/attack-login.pcap -- $BF/benign.pcap $Q/benign.pcap
run 1093003 web_login_failure_storm_password_incorrect $BF/attack.pcap -- $BF/benign.pcap
run 1093004 web_login_failure_storm_login_failed $BF/attack-login.pcap -- $BF/benign.pcap
run 1093010 xss_in_http_uri $X/attack.pcap -- $X/benign.pcap $Q/benign.pcap $BF/benign.pcap
run 1093011 xss_in_http_body $X/attack.pcap -- $X/benign.pcap $BF/benign.pcap
run 1093020 sqli_in_http_uri $Q/attack.pcap -- $Q/benign.pcap $X/benign.pcap $BF/benign.pcap
run 1093021 mysql_syntax_error_in_response $Q/attack.pcap -- $Q/benign.pcap $X/benign.pcap
run 1093030 nmap_syn_probe_window_1024 $N/attack.pcap -- $N/benign.pcap $N/attack-connect.pcap $X/benign.pcap $BF/benign.pcap
run 1093031 closed_port_reset_storm $N/attack.pcap $N/attack-connect.pcap -- $N/benign.pcap $X/benign.pcap $BF/benign.pcap
run 1093032 internal_syn_fanout $N/attack-connect.pcap $N/attack.pcap -- $N/benign.pcap $X/benign.pcap $BF/benign.pcap
run 1093033 nmap_os_probe_t3 $N/attack.pcap -- $N/benign.pcap $N/attack-connect.pcap $X/benign.pcap $BF/benign.pcap
run 1093034 nmap_os_probe_ecn $N/attack.pcap -- $N/benign.pcap $N/attack-connect.pcap $X/benign.pcap $BF/benign.pcap
run 1093035 nmap_nse_http_user_agent $N/attack.pcap -- $N/benign.pcap $N/attack-connect.pcap $X/benign.pcap $BF/benign.pcap
if [ -n "$MET" ]; then  # the Meterpreter attack pcaps are not in the repo (traces/REMOTE-ONLY.txt); copy their sidecars next to them
  for f in attack attack-x64 attack-python attack-osx; do cp -n "$M/$f.provenance.json" "$MET/" 2>/dev/null; done
  cp -n "$M/verify.json" "$MET/" 2>/dev/null
  run 1093040 meterpreter_x86_stage_transfer $MET/attack.pcap -- $M/benign.pcap $N/benign.pcap $X/benign.pcap
  run 1093041 meterpreter_x64_stage_transfer $MET/attack-x64.pcap -- $M/benign.pcap $N/benign.pcap $X/benign.pcap
  run 1093042 meterpreter_python_stage_transfer $MET/attack-python.pcap -- $M/benign.pcap $N/benign.pcap $X/benign.pcap
  run 1093043 meterpreter_osx_x64_midstager $MET/attack-osx.pcap -- $M/benign.pcap $N/benign.pcap $X/benign.pcap
else echo "SKIP 1093040-1093043: pass the directory holding the Meterpreter attack pcaps"; fi
exit $rc
