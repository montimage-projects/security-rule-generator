#!/usr/bin/env bash
# probe_attrs.sh (MMT-DPI extraction of every attribute the rules read) on the attack pcaps, and the existing-rule
# comparison: every stock rule of the mmt-security checkout (rules/*.so, run from the checkout, read-only) on every pcap.
set -u
W=$HOME/experiments/cic-ids2017-rulegen/mmt
export MMT_SEC_REPO=$HOME/workspace/montimage/mmt-security-tii MMT_DPI_DIR=$HOME/mmt-latest/dpi
export LD_LIBRARY_PATH=$MMT_DPI_DIR/lib
S=$W/skills/mmt-rule-generator/scripts
cd "$W"
echo "### probe_attrs.sh"
"$S/probe_attrs.sh" pcap/285.dvwa_web_attacks.attack-brute.pcap tcp.p_payload tcp.payload_len http.uri meta.utime 2>&1 | grep packets
"$S/probe_attrs.sh" pcap/285.dvwa_web_attacks.attack-xss.pcap tcp.p_payload http.uri 2>&1 | grep packets
"$S/probe_attrs.sh" pcap/285.dvwa_web_attacks.attack-sqli.pcap tcp.p_payload http.uri 2>&1 | grep packets
"$S/probe_attrs.sh" pcap/288.meterpreter_session.attack.pcap tcp.p_payload tcp.payload_len tcp.src_port tcp.dest_port 2>&1 | grep packets
"$S/probe_attrs.sh" pcap/288.meterpreter_session.attack-shell.pcap tcp.p_payload tcp.src_port 2>&1 | grep packets
"$S/probe_attrs.sh" pcap/292.internal_scan.attack.pcap tcp.flags tcp.dest_port ip.src ip.dst arp.ar_op arp.ar_sip arp.ar_tip arp.ar_sha arp.ar_tha 2>&1 | grep packets
echo "### existing rules (stock rules/*.so of the checkout) on every pcap: cd \$MMT_SEC_REPO && ./mmt_sec_standalone -t <pcap> -f out/stock.<name>/"
for p in pcap/*.pcap; do
  n=$(basename "$p" .pcap); o=$W/out/stock.$n; rm -rf "$o"; mkdir -p "$o"
  ( cd "$MMT_SEC_REPO" && ./mmt_sec_standalone -t "$W/$p" -f "$o/" ) > "logs/stock.$n.log" 2>&1 || echo "RUN FAIL $n"
  printf '%-44s %s\n' "$n" "$(cat $o/*.csv 2>/dev/null | awk -F, '{print $5}' | sort -n | uniq -c | awk '{printf "%s:%s ", $2, $1}')"
done
