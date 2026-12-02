#!/usr/bin/env bash
# Extra checks for issue #91 MMT rules: probe_attrs.sh on every attack pcap (MMT-DPI extracts the attributes the rules
# read), the failing candidates' benign counts, and the existing-rule comparison (every compiled rule of the
# mmt-security checkout, copied to ./stock, run once per pcap of this bundle).
set -u
W=$HOME/experiments/attack-us26-rulegen/mmt
export MMT_SEC_REPO=$HOME/workspace/montimage/mmt-security-tii LD_LIBRARY_PATH=$HOME/mmt-latest/dpi/lib
S=$HOME/workspace/montimage-projects/security-rule-generator-attack-us26/skills/mmt-rule-generator/scripts
SEC=$MMT_SEC_REPO
cd "$W"
echo "### probe_attrs.sh"
for pa in "265.port_scan.attack:tcp.flags tcp.dest_port udp.dest_port udp.src_port ip.src ip.dst meta.utime" \
          "267.tcp_host_sweep.attack:tcp.flags ip.src ip.dst" \
          "268.bsd_rservices_remote_shell.attack:tcp.dest_port tcp.p_payload tcp.payload_len" \
          "269.http_sqli.attack:tcp.p_payload tcp.payload_len tcp.src_port http.uri http.method" \
          "270.ares_c2.attack:tcp.p_payload tcp.payload_len http.uri http.server" \
          "272.dvwa_web_attacks.attack:tcp.p_payload tcp.payload_len http.uri http.method" \
          "272.dvwa_web_attacks.attack-brute:tcp.p_payload http.uri" \
          "276.loic_http_flood.attack:tcp.p_payload tcp.payload_len tcp.dest_port http.method" \
          "277.loic_tcp_flood.attack:tcp.p_payload tcp.payload_len tcp.src_port tcp.dest_port"; do
  p=${pa%%:*}; a=${pa#*:}
  echo "## $p"; "$S/probe_attrs.sh" "pcap/$p.pcap" $a 2>&1 | tail -n 12
done
echo "### existing rules (stock + TII bundle, $(ls $SEC/rules/*.so | wc -l) compiled .so) per pcap"
rm -rf stock; mkdir -p stock/rules; cp $SEC/rules/*.so stock/rules/
cd stock
for p in ../pcap/*.pcap; do
  n=$(basename "$p" .pcap); rm -rf "out/$n"; mkdir -p "out/$n"
  "$SEC/mmt_sec_standalone" -t "$p" -f "out/$n/" > /dev/null 2>&1 || echo "RUN FAIL $n"
  printf '%-40s %s\n' "$n" "$(cat out/$n/*.csv 2>/dev/null | awk -F, '{print $5}' | sort -n | uniq -c | awk '{printf "%s:%s ", $2, $1}')"
done
