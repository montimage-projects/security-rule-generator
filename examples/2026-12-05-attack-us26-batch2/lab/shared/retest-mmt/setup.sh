set -e
cd ~/experiments/attack-us26-b2/refresh
for f in traces/*/*.pcap; do l=$(basename $(dirname $f)); m=$(basename $f .pcap); cp $f retest-mmt/traces/${l}__${m}.pcap; done
cd retest-mmt/traces; sha256sum *.pcap; ls ../rules | wc -l
ls ~/experiments/attack-us26-b2/refresh/labs/*/out | head -80
