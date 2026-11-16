#!/usr/bin/env bash
# compare.sh <orig.xml> <orig_id> <new.xml> <new_id> : alert counts per check/pcap for both rules
R=/home/montimage/workspace/montimage/mmt-security; export LD_LIBRARY_PATH=/opt/mmt/dpi/lib
W=$(mktemp -d); mkdir -p $W/rules
$R/compile_rule $W/rules/o.so $1 >/dev/null 2>&1; $R/compile_rule $W/rules/n.so $3 >/dev/null 2>&1
printf '%-48s %6s %6s\n' pcap "orig$2" "new$4"
for p in $R/check/pcap/*.pcap; do
  rm -rf $W/out; mkdir $W/out; (cd $W && $R/mmt_sec_standalone -t $p -f $W/out/ >/dev/null 2>&1)
  o=$(cat $W/out/*.csv 2>/dev/null | awk -F, -v id=$2 '$5==id' | wc -l); n=$(cat $W/out/*.csv 2>/dev/null | awk -F, -v id=$4 '$5==id' | wc -l)
  [ "$o$n" != "00" ] && printf '%-48s %6s %6s %s\n' $(basename $p) $o $n "$([ $o != $n ] && echo '<-- differs')"
done; rm -rf $W
