#!/bin/bash
W=~/experiments/attack-us26-b2/rulegen/snort-G2
. ~/experiments/attack-us26-b2/bin/env.sh
S=$SRG/skills/snort-rule-generator/scripts
eval "$($S/cyberlab_deps.sh acquire --session snort-G2 --session-file $W/cyberlab-session --repo $W/repo 2>/dev/null)"
lab=$W/repo/labs/$1; shift
for t in "$@"; do $CL/cyberlab craft $lab $t --script gen.py 2>&1 | grep -E "FAIL|RESULT|NOTE trace|Error|WARN" ; done
