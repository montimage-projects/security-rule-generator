#!/usr/bin/env bash
# Regenerate every trace of the three cyberlab missions with the final lab files, then verify, document and check
# that nothing is left running. Run on lg-remote.
set -u
W=$HOME/experiments/cic-ids2017-rulegen/mmt
export CYBERLAB_DIR=$HOME/workspace/montimage-projects/cyberlab CYBERLAB_TIMEOUT=600
CL=$CYBERLAB_DIR/skills/cyberlab/scripts
cd "$W/labs"
for m in attack-brute attack-brute-slow attack-xss attack-sqli benign; do $CL/cyberlab run 285.dvwa_web_attacks $m 2>&1 | grep -E '^(RESULT|FAIL|Error|NOTE trace)'; done
for m in attack attack-msf4 attack-shell benign; do $CL/cyberlab run 288.meterpreter_session $m 2>&1 | grep -E '^(RESULT|FAIL|Error|NOTE trace)'; done
for m in attack benign; do $CL/cyberlab run 292.internal_scan $m 2>&1 | grep -E '^(RESULT|FAIL|Error|NOTE trace)'; done
for l in 285.dvwa_web_attacks 288.meterpreter_session 292.internal_scan; do
  echo "### $l"; $CL/cyberlab verify $l 2>&1 | grep -E '^(RESULT|FAIL|WARN)'; $CL/cyberlab doc $l 2>&1 | grep -E 'WARN|PASS'; $CL/cyberlab status $l 2>&1
done
