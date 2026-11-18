#!/bin/bash
cd /c
run() { # rule id dir...
  local rule=$1 id=$2; shift 2
  args=(); for p in $(find "$@" -name '*.pcap' | sort); do args+=(--attack "$p"); done
  echo "### $rule"
  MMT_SEC_REPO=/repo /skill/scripts/test_rule.sh --rule rules/$rule --id $id --min-alerts 0 "${args[@]}" 2>&1 | grep -E 'attack|FAIL|RESULT' | sed -E 's#PASS attack +##'
}
run old-230.xml 230 pcaps/danfoss-old pcaps/danfoss-new
run new-230.xml 230 pcaps/danfoss-old pcaps/danfoss-new
run old-231.xml 231 pcaps/bw-old pcaps/bw-new
run new-231.xml 231 pcaps/bw-old pcaps/bw-new
