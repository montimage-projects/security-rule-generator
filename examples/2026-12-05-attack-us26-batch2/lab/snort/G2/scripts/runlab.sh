#!/bin/bash
# usage: runlab.sh <lab> <mode>...   (serial; one lab at a time)
set -u
W=~/experiments/attack-us26-b2/rulegen/snort-G2
. ~/experiments/attack-us26-b2/bin/env.sh
S=$SRG/skills/snort-rule-generator/scripts
eval "$($S/cyberlab_deps.sh acquire --session snort-G2 --session-file $W/cyberlab-session --repo $W/repo 2>/dev/null)"
echo "CL=$CL"
lab=$W/repo/labs/$1; shift
$CL/cyberlab check $lab 2>&1 | tail -4
for m in "$@"; do
  echo "=== run $m"; CYBERLAB_TIMEOUT=${CYBERLAB_TIMEOUT:-300} $CL/cyberlab run $lab $m 2>&1 | grep -vE "^\s*$" | tail -25
done
$CL/cyberlab status $lab 2>&1 | tail -3
