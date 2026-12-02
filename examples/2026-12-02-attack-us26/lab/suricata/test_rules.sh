#!/usr/bin/env bash
# Re-run every lab test of the ATTACK-US26 Suricata rules (issue #91) on lg-remote (Linux + Docker).
# Usage: test_rules.sh <rules-dir> <labs-dir> <evidence-dir>
#   rules-dir: examples/2026-12-02-attack-us26/rules-suricata   labs-dir: examples/2026-12-02-attack-us26/lab/suricata/labs
#   S (env): the skill's scripts dir, default skills/suricata-rule-generator/scripts of this checkout.
# Each line runs the skill's own test_rule.sh (shape, lint, cyberlab provenance + verify, runtime, attack >= 1, benign = 0),
# then the combined file all-suricata.rules is linted and replayed on every trace (cross-rule matrix).
set -u
RD="$(cd "${1:?rules-dir}" && pwd)"; LD="$(cd "${2:?labs-dir}" && pwd)"; EV="${3:?evidence-dir}"; mkdir -p "$EV"
HERE="$(cd "$(dirname "$0")" && pwd)"
S="${S:-$(cd "$HERE/../../../../skills/suricata-rule-generator/scripts" && pwd)}"
t() { # sid name lab "attack traces" "benign traces" [extra benign paths]
  local sid=$1 name=$2 lab=$3 a="" b=""
  for x in $4; do a="$a --attack $LD/$lab/out/$x.pcap"; done
  for x in $5; do b="$b --benign $LD/$lab/out/$x.pcap"; done
  for x in ${6:-}; do b="$b --benign $LD/$x"; done
  echo "### $sid $name"
  "$S/test_rule.sh" --rule "$RD/$name.rules" --sid "$sid" $a $b --evidence "$EV/$sid" | grep -v '^  '
}
t 1092001 1092001.nmap_raw_syn_scan        t1046-scan      "attack"                         "attack-connect benign"
t 1092002 1092002.port_scan_rst_burst      t1046-scan      "attack attack-connect"          "benign" "t1498-loic/out/attack-http.pcap t1498-loic/out/attack-http-legacy.pcap"
t 1092010 1092010.sqli_in_uri              t1190-sqli      "attack"                         "attack-post benign"
t 1092011 1092011.sqli_in_body             t1190-sqli      "attack-post"                    "attack benign benign-body"
t 1092020 1092020.ares_agent_c2_request    t1203-ares      "attack"                         "benign"
t 1092021 1092021.ares_c2_server_header    t1203-ares      "attack"                         "benign"
t 1092030 1092030.xss_in_uri               t1210-webattack "attack-xss"                     "attack-brute attack-brute-post attack-cmdi benign"
t 1092031 1092031.xss_in_body              t1210-webattack "attack-xss"                     "attack-brute attack-brute-post attack-cmdi benign" "t1190-sqli/out/benign-body.pcap"
t 1092032 1092032.web_login_bruteforce_get t1210-webattack "attack-brute"                   "attack-xss attack-brute-post attack-cmdi benign"
t 1092033 1092033.web_login_bruteforce_post t1210-webattack "attack-brute-post"             "attack-xss attack-brute attack-cmdi benign"
t 1092034 1092034.cmd_injection_in_body    t1210-webattack "attack-cmdi"                    "attack-xss attack-brute attack-brute-post benign" "t1190-sqli/out/benign-body.pcap"
t 1092040 1092040.loic_http_flood          t1498-loic      "attack-http attack-http-legacy" "benign attack-tcp attack-tcp-random"
t 1092041 1092041.loic_tcp_default_message t1498-loic      "attack-tcp attack-tcp-random"   "benign attack-http attack-http-legacy"
t 1092042 1092042.tcp_small_segment_flood  t1498-loic      "attack-tcp attack-tcp-random"   "benign attack-http"
echo "### lint all-suricata.rules"
"$S/suricata.sh" lint --rules "$HERE/all-suricata.rules" | grep -E 'PASS|FAIL'
echo "### matrix (all-suricata.rules on every lab trace): gid:sid count"
for p in "$LD"/*/out/*.pcap; do l=$(basename "$(dirname "$(dirname "$p")")"); n=$(basename "$p" .pcap); o="$EV/matrix-$l-$n"; rm -rf "$o"
  "$S/suricata.sh" replay --rules "$HERE/all-suricata.rules" --pcap "$p" --out "$o" > "$o.log" 2>&1 || echo "replay FAIL $p"
  echo "MATRIX $l/$n: $("$S/suricata.sh" count --alerts "$o/eve.json" | tr '\n' ' ')"
done
