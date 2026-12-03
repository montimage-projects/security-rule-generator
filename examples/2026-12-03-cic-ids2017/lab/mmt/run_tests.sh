#!/usr/bin/env bash
# Issue #90 (CIC-IDS2017 Thursday) MMT lab tests, run on lg-remote. Compiles every rule with -Werror into ./rules,
# checks XML well-formedness with xmllint (alpine container), runs test_rule.sh per rule on its attack pcaps and on
# all three labs' benign pcaps, then one mmt_sec_standalone run per pcap with every new rule loaded (cross matrix),
# the same on the pcaps re-segmented to a 1500-byte MTU (reseg.py), and on pcapng copies.
set -u
W=$HOME/experiments/cic-ids2017-rulegen/mmt
export MMT_SEC_REPO=$HOME/workspace/montimage/mmt-security-tii MMT_DPI_DIR=$HOME/mmt-latest/dpi
export LD_LIBRARY_PATH=$MMT_DPI_DIR/lib
S=$W/skills/mmt-rule-generator/scripts
SEC=$MMT_SEC_REPO
VG=${VG:-}
cd "$W"
mkdir -p pcap rules out logs mtu ng
# 0. traces: copy the cyberlab outputs into pcap/<lab>.<trace>.pcap
for lab in 285.dvwa_web_attacks 288.meterpreter_session 292.internal_scan; do
  for f in labs/$lab/out/*.pcap; do cp "$f" "pcap/$lab.$(basename "$f")"; done
done
# 1. XML well-formedness (xmllint is not installed on the host)
docker run --rm -v "$W/xml:/x:ro" alpine:3.20 sh -c 'apk add -q --no-cache libxml2-utils >/dev/null && for f in /x/*.xml; do xmllint --noout "$f" && echo "XMLLINT OK $(basename $f)"; done' 2>&1
# 2. compile into ./rules (the cwd the standalone loads from)
rm -f rules/*.so
for x in xml/*.xml; do
  id=$(basename "$x" | cut -d. -f1)
  ( "$SEC/compile_rule" "rules/$id.so" "$x" "-Werror" ) > "logs/compile.$id.log" 2>&1
  if [ -f "rules/$id.so" ] && ! grep -qE 'ERROR_SEC|HALT_SEC|warning:|error:' "logs/compile.$id.log"; then echo "COMPILE OK $id"; else echo "COMPILE FAIL $id"; grep -E 'error|warning|HALT|ERROR' "logs/compile.$id.log" | head -5; fi
done
# 3. per-rule test_rule.sh (every attack pcap >= 1 alert, every benign pcap 0)
BEN="285.dvwa_web_attacks.benign 288.meterpreter_session.benign 292.internal_scan.benign"
t() { # id name attack-stem [more attack stems]
  local id=$1 x=xml/$1.$2.xml; shift 2
  local args=()
  for s in "$@"; do args+=(--attack "pcap/$s.pcap"); done
  for b in $BEN; do args+=(--benign "pcap/$b.pcap"); done
  echo "### rule $id: test_rule.sh --rule $x --id $id ${args[*]} $VG"
  "$S/test_rule.sh" --rule "$x" --id "$id" "${args[@]}" $VG 2>&1 | grep -E '^(PASS|FAIL|NOTE|RESULT)' | cut -c1-260
}
t 285 http_login_bruteforce        285.dvwa_web_attacks.attack-brute 285.dvwa_web_attacks.attack-brute-slow
t 286 http_xss                     285.dvwa_web_attacks.attack-xss
t 287 http_sqli                    285.dvwa_web_attacks.attack-sqli
t 288 meterpreter_reflective_stage 288.meterpreter_session.attack 288.meterpreter_session.attack-msf4
t 289 meterpreter_python_stage     288.meterpreter_session.attack 288.meterpreter_session.attack-msf4
t 290 meterpreter_tlv_session      288.meterpreter_session.attack 288.meterpreter_session.attack-msf4
t 291 windows_cmd_reverse_shell    288.meterpreter_session.attack-shell
t 292 internal_tcp_port_scan       292.internal_scan.attack
t 293 internal_scan_reset_sweep    292.internal_scan.attack
t 294 arp_sweep                    292.internal_scan.attack
# 4. cross matrix: all new rules loaded from ./rules, one run per pcap; then the MTU re-segmented and pcapng copies
ids=$(ls xml/*.xml | xargs -n1 basename | cut -d. -f1 | tr '\n' ' ')
matrix() { # title, pcaps...
  echo "### $1"
  shift
  printf '%-52s' pcap; for i in $ids; do printf '%6s' $i; done; echo
  for p in "$@"; do
    [ -f "$p" ] || continue
    n=$(basename "$p"); n=${n%.*}; o=out/$(basename "$(dirname "$p")").$n; rm -rf "$o"; mkdir -p "$o"
    "$SEC/mmt_sec_standalone" -t "$p" -f "$o/" > "logs/run.$(basename "$o").log" 2>&1 || echo "RUN FAIL $n"
    printf '%-52s' "$n"
    for i in $ids; do printf '%6s' "$(cat $o/*.csv 2>/dev/null | awk -F, -v id=$i '$5==id' | wc -l)"; done; echo
  done
}
matrix "matrix (all new rules): cd $W && $SEC/mmt_sec_standalone -t <pcap> -f out/<name>/" pcap/*.pcap
for p in pcap/*.pcap; do python3 reseg.py "$p" "mtu/$(basename "$p")" 2>/dev/null; done
matrix "matrix on the traces re-segmented to a 1500-byte MTU (python3 reseg.py pcap/<p> mtu/<p>)" mtu/*.pcap
for p in pcap/*attack*.pcap; do editcap -F pcapng "$p" "ng/$(basename "$p" .pcap).pcapng"; done
matrix "matrix on pcapng copies of the attack traces (editcap -F pcapng)" ng/*.pcapng
