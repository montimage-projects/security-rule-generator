#!/usr/bin/env bash
# Step-5 candidate designs of the threshold rules: each candidate is the chosen XML with its constants changed (sed),
# tested with test_rule.sh on the same attack and benign pcaps. Prints the attack and benign alert counts per candidate.
set -u
W=$HOME/experiments/attack-us26-rulegen/mmt
export MMT_SEC_REPO=$HOME/workspace/montimage/mmt-security-tii LD_LIBRARY_PATH=$HOME/mmt-latest/dpi/lib
S=$HOME/workspace/montimage-projects/security-rule-generator-attack-us26/skills/mmt-rule-generator/scripts
cd "$W"; mkdir -p candidates
c() { # label xml sed-expr attack benign id
  local f=candidates/$1.xml; sed -e "$3" "xml/$2.xml" > "$f"
  local out; out=$("$S/test_rule.sh" --rule "$f" --id "$6" --attack "pcap/$4.pcap" --benign "pcap/$5.pcap" 2>&1)
  printf '%-34s attack=%-4s benign=%-4s %s\n' "$1" "$(echo "$out" | grep -oP '^(PASS|FAIL) attack\s+\S+: \K[0-9]+' | head -1)" "$(echo "$out" | grep -oP '^(PASS|FAIL) benign\s+\S+: \K[0-9]+' | head -1)" "$(echo "$out" | grep '^RESULT')"
}
c 265.A.20ports_5s   265.tcp_port_scan 's/x/x/' 265.port_scan.attack 265.port_scan.benign 265
c 265.B.10ports_3s   265.tcp_port_scan 's/#define VS_NEED 20/#define VS_NEED 10/;s/#define VS_WIN 5/#define VS_WIN 3/' 265.port_scan.attack 265.port_scan.benign 265
c 265.C.50ports_10s  265.tcp_port_scan 's/#define VS_NEED 20/#define VS_NEED 50/;s/#define VS_WIN 5/#define VS_WIN 10/' 265.port_scan.attack 265.port_scan.benign 265
c 266.A.20ports_5s   266.udp_port_scan 's/x/x/' 265.port_scan.attack 265.port_scan.benign 266
c 266.B.10ports_5s   266.udp_port_scan 's/#define VS_NEED 20/#define VS_NEED 10/' 265.port_scan.attack 265.port_scan.benign 266
c 266.C.40ports_10s  266.udp_port_scan 's/#define VS_NEED 20/#define VS_NEED 40/;s/#define VS_WIN 5/#define VS_WIN 10/' 265.port_scan.attack 265.port_scan.benign 266
c 275.A.10_in_60s    275.http_login_bruteforce 's/x/x/' 272.dvwa_web_attacks.attack-brute 272.dvwa_web_attacks.benign 275
c 275.B.5_in_60s     275.http_login_bruteforce 's/#define BF_NEED 10/#define BF_NEED 5/' 272.dvwa_web_attacks.attack-brute 272.dvwa_web_attacks.benign 275
c 275.C.20_in_60s    275.http_login_bruteforce 's/#define BF_NEED 10/#define BF_NEED 20/' 272.dvwa_web_attacks.attack-brute 272.dvwa_web_attacks.benign 275
c 275.D.3_in_60s     275.http_login_bruteforce 's/#define BF_NEED 10/#define BF_NEED 3/' 272.dvwa_web_attacks.attack-brute 272.dvwa_web_attacks.benign 275
c 276.A.100_per_s    276.loic_http_flood 's/x/x/' 276.loic_http_flood.attack 276.loic_http_flood.benign 276
c 276.B.50_per_s     276.loic_http_flood 's/#define HR_NEED 100/#define HR_NEED 50/' 276.loic_http_flood.attack 276.loic_http_flood.benign 276
c 276.C.500_per_s    276.loic_http_flood 's/#define HR_NEED 100/#define HR_NEED 500/' 276.loic_http_flood.attack 276.loic_http_flood.benign 276
c 277.A.200_oneway   277.tcp_small_segment_flood 's/x/x/' 277.loic_tcp_flood.attack 277.loic_tcp_flood.benign 277
c 277.B.200_no_reply_check 277.tcp_small_segment_flood 's/ \&\& e->replies \* 20 < e->small//' 277.loic_tcp_flood.attack 277.loic_tcp_flood.benign 277
c 277.C.2000_oneway  277.tcp_small_segment_flood 's/#define SF_NEED 200/#define SF_NEED 2000/' 277.loic_tcp_flood.attack 277.loic_tcp_flood.benign 277
c 277.A.on_background         277.tcp_small_segment_flood 's/x/x/' 277.loic_tcp_flood.attack background 277
c 277.B.no_reply_check.on_background 277.tcp_small_segment_flood 's/ \&\& e->replies \* 20 < e->small//' 277.loic_tcp_flood.attack background 277
