#!/usr/bin/env bash
# Kitsune #89 MMT lab tests (lg-remote). Compiles every rule with -Werror into ./rules, runs test_rule.sh per rule on
# full and 200-byte-snap copies of its attack/benign pcaps, then one mmt_sec_standalone run per pcap with all rules.
set -u
W=$HOME/experiments/kitsune/lab-mmt
export MMT_SEC_REPO=$HOME/workspace/montimage/mmt-security-tii MMT_DPI_DIR=$HOME/mmt-latest/dpi
export LD_LIBRARY_PATH=$MMT_DPI_DIR/lib
S=$HOME/workspace/montimage-projects/security-rule-generator-kitsune/skills/mmt-rule-generator/scripts
SEC=$MMT_SEC_REPO
cd "$W"
mkdir -p pcap rules out logs
# 1. pcaps: lab captures from cyberlab, crafted from gen_crafted.py; every one also cut to a 200-byte snap
for l in 254.nmap_os_scan 260.hping3_syn_dos 261.tls_renegotiation; do
  for m in attack benign; do cp -f cyberlab/$l/out/$m.pcap pcap/$l.$m.pcap; done
done
python3 gen_crafted.py crafted >/dev/null && cp -f crafted/*.pcap pcap/ && rm -f pcap/*.s200.pcap
for f in pcap/*.pcap; do case $f in *.s200.pcap) ;; *) editcap -F pcap -s 200 "$f" "${f%.pcap}.s200.pcap";; esac; done
# 2. compile into ./rules (the cwd the standalone loads from)
rm -f rules/*.so
for x in xml/*.xml; do
  id=$(basename "$x" | cut -d. -f1)
  ( "$SEC/compile_rule" "rules/$id.so" "$x" "-Werror" ) > "logs/compile.$id.log" 2>&1
  if [ -f "rules/$id.so" ] && ! grep -qE 'ERROR_SEC|HALT_SEC|warning:|error:' "logs/compile.$id.log"; then echo "COMPILE OK $id"; else echo "COMPILE FAIL $id"; grep -E 'error|warning|HALT|ERROR' "logs/compile.$id.log" | head -5; fi
done
# 3. per-rule test_rule.sh (attack >= 1 alert, benign 0), full and s200
t() { # id name benign-stem attack-stem [more attack stems]
  local id=$1 x=xml/$1.$2.xml b=$3; shift 3; local a=("$@")
  for v in "" ".s200"; do
    local args=()
    for s in "${a[@]}"; do args+=(--attack "pcap/$s$v.pcap"); done
    args+=(--benign "pcap/$b$v.pcap")
    echo "### rule $id snap${v:-full}: test_rule.sh --rule $x --id $id ${args[*]} $VG"
    "$S/test_rule.sh" --rule "$x" --id "$id" "${args[@]}" $VG 2>&1 | grep -E '^(PASS|FAIL|NOTE|RESULT)|sample' | cut -c1-300
  done
}
VG=${VG:-}
t 254 nmap_os_scan            254.nmap_os_scan.benign          254.nmap_os_scan.attack
t 255 http_cgi_fuzzing        255.http_cgi_fuzzing.benign      255.http_cgi_fuzzing.attack
t 256 rtp_video_injection     256.rtp_video_injection.benign   256.rtp_video_injection.attack 256.rtp_video_injection.attack_ssrc
t 257 arp_mitm_poisoning      257.arp_mitm_poisoning.benign    257.arp_mitm_poisoning.attack
t 259 ssdp_flood              259.ssdp_flood.benign            259.ssdp_flood.attack
t 260 hping3_syn_dos          260.hping3_syn_dos.benign        260.hping3_syn_dos.attack
t 261 tls_renegotiation       261.tls_renegotiation.benign     261.tls_renegotiation.attack
t 262 mirai_telnet_bruteforce 262.mirai_telnet_bruteforce.benign 262.mirai_telnet_bruteforce.attack
t 263 mirai_telnet_scan       263.mirai_telnet_scan.benign     263.mirai_telnet_scan.attack
t 264 mirai_telnet_payload    262.mirai_telnet_bruteforce.benign 262.mirai_telnet_bruteforce.attack
# 4. cross matrix: all rules loaded from ./rules, cwd = lab-mmt, one run per s200 pcap
echo "### matrix (s200 pcaps, all rules): cd $W && $SEC/mmt_sec_standalone -t pcap/<p>.s200.pcap -f out/<p>/"
ids="254 255 256 257 259 260 261 262 263 264"
printf '%-46s' pcap; for i in $ids; do printf '%6s' $i; done; echo
for p in pcap/*.s200.pcap; do
  n=$(basename "$p" .s200.pcap); rm -rf "out/$n"; mkdir -p "out/$n"
  "$SEC/mmt_sec_standalone" -t "$p" -f "out/$n/" > "logs/run.$n.log" 2>&1 || echo "RUN FAIL $n"
  printf '%-46s' "$n"
  for i in $ids; do printf '%6s' "$(cat out/$n/*.csv 2>/dev/null | awk -F, -v id=$i '$5==id' | wc -l)"; done; echo
done
