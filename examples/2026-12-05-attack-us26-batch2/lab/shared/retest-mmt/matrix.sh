set -u
. ~/experiments/attack-us26-b2/bin/env.sh
W=~/experiments/attack-us26-b2/refresh/retest-mmt
cd $W
mkdir -p logs/matrix
one() { r="$1"; id=$(basename "$r" | cut -d. -f1); args=(); for t in traces/*.pcap; do args+=(--benign "$t"); done
  mmt-test-rule --rule "$r" --id "$id" "${args[@]}" > logs/matrix/$id.log 2>&1; echo "$id rc=$?"; }
export -f one
ls rules/*.xml | xargs -P3 -I{} bash -c 'one {}'
