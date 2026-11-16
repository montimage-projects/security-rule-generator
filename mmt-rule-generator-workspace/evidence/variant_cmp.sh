R=/home/montimage/workspace/montimage/mmt-security; export LD_LIBRARY_PATH=/opt/mmt/dpi/lib; W=$(mktemp -d); mkdir -p $W/rules $W/out
$R/compile_rule $W/rules/o.so $R/rules/77.log4shell_attack.xml >/dev/null 2>&1; $R/compile_rule $W/rules/n.so /tmp/mrg-eval3/B-log4shell/repo/rules/230.log4shell_jndi_lookup.xml >/dev/null 2>&1
(cd $W && $R/mmt_sec_standalone -t /tmp/mrg-variant/variants.pcap -f $W/out/ >/dev/null 2>&1)
echo "orig77=$(cat $W/out/*.csv | awk -F, '$5==77' | wc -l)  B-iter2-230=$(cat $W/out/*.csv | awk -F, '$5==230' | wc -l)"; rm -rf $W
