#!/usr/bin/env bash
# usage: run.sh <id> <attack pcap>... ; benign = every other pcap in the matrix
. ~/experiments/attack-us26-b3/bin/env.sh
W=$B3/rulegen/mmt-G2; cd $W; mkdir -p logs
id=$1; shift
rule=$(ls rules/$id.*.xml)
args=(); for a in "$@"; do args+=(--attack "$a"); done
for b in $(cat benign.list); do skip=0; for a in "$@"; do [ "$(realpath $a)" = "$(realpath $b)" ] && skip=1; done; [ $skip = 0 ] && args+=(--benign "$b"); done
mmt-test-rule --rule $rule --id $id "${args[@]}" > logs/$id.log 2>&1; echo "exit $?" >> logs/$id.log

