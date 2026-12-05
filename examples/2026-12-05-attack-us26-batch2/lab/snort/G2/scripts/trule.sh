#!/bin/bash
# usage: trule.sh <rulefile-in-repo/rules> <sid> <evidence-name> -- <test_rule args...>
set -u
W=~/experiments/attack-us26-b2/rulegen/snort-G2
. ~/experiments/attack-us26-b2/bin/env.sh
S=$SRG/skills/snort-rule-generator/scripts
rf=$1; sid=$2; ev=$3; shift 4
cd $W/repo
$S/test_rule.sh --rule rules/$rf --sid $sid --evidence $W/evidence/$ev "$@" 2>&1 | grep -vE "^\s*$"
echo "exit=${PIPESTATUS[0]}"
