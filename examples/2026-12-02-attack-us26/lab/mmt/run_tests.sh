#!/usr/bin/env bash
# Issue #91 (attack-us26) MMT lab tests, run on lg-remote. Compiles every rule with -Werror into ./rules, checks XML
# well-formedness with xmllint (alpine container), runs test_rule.sh per rule on its attack/benign pcaps, then one
# mmt_sec_standalone run per pcap with every new rule loaded (cross matrix), the Kitsune bundle pcaps included.
set -u
W=$HOME/experiments/attack-us26-rulegen/mmt
export MMT_SEC_REPO=$HOME/workspace/montimage/mmt-security-tii MMT_DPI_DIR=$HOME/mmt-latest/dpi
export LD_LIBRARY_PATH=$MMT_DPI_DIR/lib
S=$HOME/workspace/montimage-projects/security-rule-generator-attack-us26/skills/mmt-rule-generator/scripts
SEC=$MMT_SEC_REPO
VG=${VG:-}
cd "$W"
mkdir -p pcap rules out logs
# 1. XML well-formedness (xmllint is not installed on the host)
docker run --rm -v "$W/xml:/x:ro" alpine:3.20 sh -c 'apk add -q --no-cache libxml2-utils >/dev/null && for f in /x/*.xml; do xmllint --noout "$f" && echo "XMLLINT OK $(basename $f)"; done' 2>&1
# 2. compile into ./rules (the cwd the standalone loads from)
rm -f rules/*.so
for x in xml/*.xml; do
  id=$(basename "$x" | cut -d. -f1)
  ( "$SEC/compile_rule" "rules/$id.so" "$x" "-Werror" ) > "logs/compile.$id.log" 2>&1
  if [ -f "rules/$id.so" ] && ! grep -qE 'ERROR_SEC|HALT_SEC|warning:|error:' "logs/compile.$id.log"; then echo "COMPILE OK $id"; else echo "COMPILE FAIL $id"; grep -E 'error|warning|HALT|ERROR' "logs/compile.$id.log" | head -5; fi
done
# 3. per-rule test_rule.sh (every attack pcap >= 1 alert, benign 0)
t() { # id name benign-stem attack-stem [more attack stems]
  local id=$1 x=xml/$1.$2.xml b=$3; shift 3
  local args=()
  for s in "$@"; do args+=(--attack "pcap/$s.pcap"); done
  args+=(--benign "pcap/$b.pcap")
  echo "### rule $id: test_rule.sh --rule $x --id $id ${args[*]} $VG"
  "$S/test_rule.sh" --rule "$x" --id "$id" "${args[@]}" $VG 2>&1 | grep -E '^(PASS|FAIL|NOTE|RESULT)' | cut -c1-260
}
t 265 tcp_port_scan               265.port_scan.benign               265.port_scan.attack
t 266 udp_port_scan               265.port_scan.benign               265.port_scan.attack
t 267 tcp_host_sweep              267.tcp_host_sweep.benign          267.tcp_host_sweep.attack
t 268 bsd_rservices_remote_shell  268.bsd_rservices_remote_shell.benign 268.bsd_rservices_remote_shell.attack
t 276 loic_http_flood             276.loic_http_flood.benign         276.loic_http_flood.attack
t 277 tcp_small_segment_flood     277.loic_tcp_flood.benign          277.loic_tcp_flood.attack
t 278 loic_default_message        277.loic_tcp_flood.benign          277.loic_tcp_flood.attack
t 269 http_sqli                   269.http_sqli.benign               269.http_sqli.attack
t 272 http_xss                    272.dvwa_web_attacks.benign        272.dvwa_web_attacks.attack
t 273 http_os_command_injection   272.dvwa_web_attacks.benign        272.dvwa_web_attacks.attack
t 274 http_path_traversal_file_inclusion 272.dvwa_web_attacks.benign 272.dvwa_web_attacks.attack
t 275 http_login_bruteforce       272.dvwa_web_attacks.benign        272.dvwa_web_attacks.attack-brute
t 270 ares_c2_agent_request       270.ares_c2.benign                 270.ares_c2.attack
t 271 ares_c2_server_header       270.ares_c2.benign                 270.ares_c2.attack
# 4. cross matrix: all new rules loaded from ./rules, one run per pcap (this bundle's, background.pcap and the Kitsune bundle's)
ids=$(ls xml/*.xml | xargs -n1 basename | cut -d. -f1 | tr '\n' ' ')
echo "### matrix (all new rules): cd $W && $SEC/mmt_sec_standalone -t <pcap> -f out/<name>/"
printf '%-52s' pcap; for i in $ids; do printf '%6s' $i; done; echo
for p in pcap/*.pcap kitsune-pcap/*.pcap; do
  [ -f "$p" ] || continue
  n=$(basename "$p" .pcap); rm -rf "out/$n"; mkdir -p "out/$n"
  "$SEC/mmt_sec_standalone" -t "$p" -f "out/$n/" > "logs/run.$n.log" 2>&1 || echo "RUN FAIL $n"
  printf '%-52s' "$n"
  for i in $ids; do printf '%6s' "$(cat out/$n/*.csv 2>/dev/null | awk -F, -v id=$i '$5==id' | wc -l)"; done; echo
done

# 5. mixed traffic: every attack pcap merged with pcap/background.pcap (shifted to the attack's first timestamp);
#    the per-rule counts must equal the attack-only counts of step 4, and the background row of step 4 must be all 0.
echo "### mixed traffic (attack + background.pcap, all new rules): editcap -t <delta> ; mergecap -F pcap ; mmt_sec_standalone"
mkdir -p merged
printf '%-52s' pcap; for i in $ids; do printf '%6s' $i; done; echo "  same-as-attack-only"
t0b=$(tshark -r pcap/background.pcap -c1 -T fields -e frame.time_epoch 2>/dev/null)
for p in pcap/*attack*.pcap; do
  n=$(basename "$p" .pcap)
  t0a=$(tshark -r "$p" -c1 -T fields -e frame.time_epoch 2>/dev/null)
  d=$(python3 -c "print($t0a - $t0b)")
  editcap -t "$d" pcap/background.pcap "merged/bg.$n.pcap" && mergecap -F pcap -w "merged/$n+bg.pcap" "$p" "merged/bg.$n.pcap"
  m="$n+bg"; rm -rf "out/$m"; mkdir -p "out/$m"
  "$SEC/mmt_sec_standalone" -t "merged/$m.pcap" -f "out/$m/" > "logs/run.$m.log" 2>&1 || echo "RUN FAIL $m"
  printf '%-52s' "$m"; same=yes
  for i in $ids; do
    a=$(cat out/$n/*.csv 2>/dev/null | awk -F, -v id=$i '$5==id' | wc -l); b=$(cat out/$m/*.csv 2>/dev/null | awk -F, -v id=$i '$5==id' | wc -l)
    printf '%6s' "$b"; [ "$a" = "$b" ] || same=no
  done; echo "  $same"
done
# 6. pcapng: the dataset's files are pcapng; two attack pcaps converted with editcap -F pcapng must give the same counts
echo "### pcapng (editcap -F pcapng)"
mkdir -p ng
for n in 265.port_scan.attack 277.loic_tcp_flood.attack 269.http_sqli.attack; do
  editcap -F pcapng "pcap/$n.pcap" "ng/$n.pcapng"; rm -rf "out/ng.$n"; mkdir -p "out/ng.$n"
  "$SEC/mmt_sec_standalone" -t "ng/$n.pcapng" -f "out/ng.$n/" > "logs/run.ng.$n.log" 2>&1 || echo "RUN FAIL ng.$n"
  a=$(cat out/$n/*.csv 2>/dev/null | wc -l); b=$(cat out/ng.$n/*.csv 2>/dev/null | wc -l)
  echo "$n: pcap $a alerts, pcapng $b alerts ($( [ "$a" = "$b" ] && echo same || echo DIFFERENT ))"
done
