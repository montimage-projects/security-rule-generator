#!/bin/bash
# Per-rule test harness for the CIC-IDS2017 Suricata rules (issue #90). Runs on lg-remote.
. $HOME/experiments/cic-ids2017-rulegen/suricata/work/paths.env
mkdir -p $WORK/evidence
pass=0; fail=0
echo "=== 1094001 web_login_bruteforce_get ==="
$S/test_rule.sh --rule $R/rules/1094001.web_login_bruteforce_get.rules --sid 1094001 --attack $R/labs/dvwa-bruteforce/out/attack.pcap --attack $R/labs/dvwa-bruteforce/out/attack-slow.pcap --benign $R/labs/dvwa-bruteforce/out/benign.pcap --benign $R/labs/dvwa-bruteforce/out/attack-post.pcap --min-alerts 1 --evidence $WORK/evidence/1094001 2>&1 | grep -E 'RESULT|PASS |FAIL |NOTE ' | sed 's/^/  /'
rc=${PIPESTATUS[0]}; if [ "$rc" = 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "  -> exit $rc"; fi
echo "=== 1094002 web_login_bruteforce_post ==="
$S/test_rule.sh --rule $R/rules/1094002.web_login_bruteforce_post.rules --sid 1094002 --attack $R/labs/dvwa-bruteforce/out/attack-post.pcap --benign $R/labs/dvwa-bruteforce/out/benign.pcap --benign $R/labs/dvwa-bruteforce/out/attack.pcap --min-alerts 1 --evidence $WORK/evidence/1094002 2>&1 | grep -E 'RESULT|PASS |FAIL |NOTE ' | sed 's/^/  /'
rc=${PIPESTATUS[0]}; if [ "$rc" = 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "  -> exit $rc"; fi
echo "=== 1094003 web_login_failure_burst ==="
$S/test_rule.sh --rule $R/rules/1094003.web_login_failure_burst.rules --sid 1094003 --attack $R/labs/dvwa-bruteforce/out/attack.pcap --attack $R/labs/dvwa-bruteforce/out/attack-slow.pcap --benign $R/labs/dvwa-bruteforce/out/benign.pcap --min-alerts 1 --evidence $WORK/evidence/1094003 2>&1 | grep -E 'RESULT|PASS |FAIL |NOTE ' | sed 's/^/  /'
rc=${PIPESTATUS[0]}; if [ "$rc" = 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "  -> exit $rc"; fi
echo "=== 1094010 web_xss_in_uri ==="
$S/test_rule.sh --rule $R/rules/1094010.web_xss_in_uri.rules --sid 1094010 --attack $R/labs/dvwa-xss/out/attack.pcap --attack $R/labs/dvwa-xss/out/attack-dom.pcap --benign $R/labs/dvwa-xss/out/benign.pcap --benign $R/labs/dvwa-sqli/out/benign.pcap --benign $R/labs/dvwa-bruteforce/out/benign.pcap --min-alerts 1 --evidence $WORK/evidence/1094010 2>&1 | grep -E 'RESULT|PASS |FAIL |NOTE ' | sed 's/^/  /'
rc=${PIPESTATUS[0]}; if [ "$rc" = 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "  -> exit $rc"; fi
echo "=== 1094011 web_xss_in_body ==="
$S/test_rule.sh --rule $R/rules/1094011.web_xss_in_body.rules --sid 1094011 --attack $R/labs/dvwa-xss/out/attack-stored.pcap --benign $R/labs/dvwa-xss/out/benign.pcap --benign $R/labs/dvwa-xss/out/attack.pcap --min-alerts 1 --evidence $WORK/evidence/1094011 2>&1 | grep -E 'RESULT|PASS |FAIL |NOTE ' | sed 's/^/  /'
rc=${PIPESTATUS[0]}; if [ "$rc" = 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "  -> exit $rc"; fi
echo "=== 1094020 web_sqli_in_uri ==="
$S/test_rule.sh --rule $R/rules/1094020.web_sqli_in_uri.rules --sid 1094020 --attack $R/labs/dvwa-sqli/out/attack.pcap --attack $R/labs/dvwa-sqli/out/attack-blind.pcap --benign $R/labs/dvwa-sqli/out/benign.pcap --benign $R/labs/dvwa-xss/out/benign.pcap --min-alerts 1 --evidence $WORK/evidence/1094020 2>&1 | grep -E 'RESULT|PASS |FAIL |NOTE ' | sed 's/^/  /'
rc=${PIPESTATUS[0]}; if [ "$rc" = 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "  -> exit $rc"; fi
echo "=== 1094021 web_sqli_in_body ==="
$S/test_rule.sh --rule $R/rules/1094021.web_sqli_in_body.rules --sid 1094021 --attack $R/labs/dvwa-sqli/out/attack-post.pcap --benign $R/labs/dvwa-sqli/out/benign.pcap --benign $R/labs/dvwa-sqli/out/attack.pcap --min-alerts 1 --evidence $WORK/evidence/1094021 2>&1 | grep -E 'RESULT|PASS |FAIL |NOTE ' | sed 's/^/  /'
rc=${PIPESTATUS[0]}; if [ "$rc" = 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "  -> exit $rc"; fi
echo "=== 1094022 web_sqli_error_response ==="
$S/test_rule.sh --rule $R/rules/1094022.web_sqli_error_response.rules --sid 1094022 --attack $R/labs/dvwa-sqli/out/attack.pcap --benign $R/labs/dvwa-sqli/out/benign.pcap --benign $R/labs/dvwa-sqli/out/attack-blind.pcap --min-alerts 1 --evidence $WORK/evidence/1094022 2>&1 | grep -E 'RESULT|PASS |FAIL |NOTE ' | sed 's/^/  /'
rc=${PIPESTATUS[0]}; if [ "$rc" = 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "  -> exit $rc"; fi
echo "=== 1094030 meterpreter_stage_x86 ==="
$S/test_rule.sh --rule $R/rules/1094030.meterpreter_stage_x86.rules --sid 1094030 --attack $R/labs/msf-meterpreter/out/attack.pcap --benign $R/labs/msf-meterpreter/out/benign.pcap --benign $R/labs/msf-meterpreter/out/attack-x64.pcap --min-alerts 1 --evidence $WORK/evidence/1094030 2>&1 | grep -E 'RESULT|PASS |FAIL |NOTE ' | sed 's/^/  /'
rc=${PIPESTATUS[0]}; if [ "$rc" = 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "  -> exit $rc"; fi
echo "=== 1094031 meterpreter_stage_x64 ==="
$S/test_rule.sh --rule $R/rules/1094031.meterpreter_stage_x64.rules --sid 1094031 --attack $R/labs/msf-meterpreter/out/attack-x64.pcap --benign $R/labs/msf-meterpreter/out/benign.pcap --benign $R/labs/msf-meterpreter/out/attack.pcap --min-alerts 1 --evidence $WORK/evidence/1094031 2>&1 | grep -E 'RESULT|PASS |FAIL |NOTE ' | sed 's/^/  /'
rc=${PIPESTATUS[0]}; if [ "$rc" = 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "  -> exit $rc"; fi
echo "=== 1094040 nmap_syn_scan ==="
$S/test_rule.sh --rule $R/rules/1094040.nmap_syn_scan.rules --sid 1094040 --attack $R/labs/internal-scan/out/attack.pcap --benign $R/labs/internal-scan/out/benign.pcap --benign $R/labs/internal-scan/out/attack-connect.pcap --benign $R/labs/dvwa-bruteforce/out/attack.pcap --min-alerts 1 --evidence $WORK/evidence/1094040 2>&1 | grep -E 'RESULT|PASS |FAIL |NOTE ' | sed 's/^/  /'
rc=${PIPESTATUS[0]}; if [ "$rc" = 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "  -> exit $rc"; fi
echo "=== 1094041 port_scan_rst_burst ==="
$S/test_rule.sh --rule $R/rules/1094041.port_scan_rst_burst.rules --sid 1094041 --attack $R/labs/internal-scan/out/attack.pcap --attack $R/labs/internal-scan/out/attack-connect.pcap --benign $R/labs/internal-scan/out/benign.pcap --min-alerts 1 --evidence $WORK/evidence/1094041 2>&1 | grep -E 'RESULT|PASS |FAIL |NOTE ' | sed 's/^/  /'
rc=${PIPESTATUS[0]}; if [ "$rc" = 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "  -> exit $rc"; fi
echo "=== 1094042 nmap_os_probe ==="
$S/test_rule.sh --rule $R/rules/1094042.nmap_os_probe.rules --sid 1094042 --attack $R/labs/internal-scan/out/attack-os.pcap --benign $R/labs/internal-scan/out/benign.pcap --benign $R/labs/internal-scan/out/attack.pcap --min-alerts 1 --evidence $WORK/evidence/1094042 2>&1 | grep -E 'RESULT|PASS |FAIL |NOTE ' | sed 's/^/  /'
rc=${PIPESTATUS[0]}; if [ "$rc" = 0 ]; then pass=$((pass+1)); else fail=$((fail+1)); echo "  -> exit $rc"; fi
echo "SUMMARY pass=$pass fail=$fail of 13"
