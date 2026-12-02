#!/usr/bin/env bash
# Host-safe self-test of this skill's scripts: no Docker, no MMT, no Snort.
#
# Usage: selftest.sh [--keep]
#
# Runs snort_parse.py on inline Snort 3 fixtures (inline content modifiers, sticky buffers,
# http_header:field, service rules, port lists, |hex|, escaped ';' and '"', pcre/detection_filter
# -> APPROX, Snort 2 syntax -> exit 2, GAP buffers, ICMP payload, parse and usage errors),
# 'bash -n' on every script, to_snort3.sh usage errors, and the verify_conversion.sh usage
# and provenance-gate cases on throwaway temp files (missing sidecar -> 3, sha256 or trace
# mismatch -> 2, crafted origin -> 2, missing/failed/stale cyberlab verify.json -> 2, decided
# before any Docker call), hostile rule text (comment/CDATA/description escaping), the equivalence
# decision (--decide) and the TODO check, plus the cyberlab_deps.sh probe/acquire/release
# cases (stub asm 2.7.0 without `deps` — the issue-37 environment — and fixture local
# checkouts via $CYBERLAB_DIR and a sibling cyberlab/ of --repo).
# The as-* cases run check_attack_signal.py: a complete report and rule pass; a missing **Signal.**,
# a Detection source with no URL or "none found", a rule without its comment and a subsection
# that does not name the rule fail (exit 2); no arguments -> exit 1. The shipped templates left
# unfilled, an empty key, "--" in an XML comment, an Attack source without a URL and an
# explanation without **Evasions.** also fail; a report with one subsection per rule passes.
# References (#51): ids with their URLs and "none found" pass; a missing **References.** or CVE
# line, a malformed id (report or rule), a rule without its References line, a rule id the
# report lacks and the References templates (final-report.md, attack-signal.md) left unfilled fail.
# CAPEC (#87): an optional CAPEC line and part pass; a malformed CAPEC id (report or rule) and a
# CAPEC id the report lacks fail; a CVE part naming CAPEC is no CAPEC part; a CAPEC id with no
# CAPEC keyword is checked too, and "; CAPEC catalog" opens no part. The fi-* cases run
# fetch_intel.py on offline fixtures: --capec for a technique and for a CVE through its CWE ids
# (cited sources, "CAPEC: none" with no CWE or no link), --bundle, exit 3 on fetch failure,
# exit 1 for a CAPEC id, --help exit 0.
# Prints "PASS|FAIL <case> <detail>" per case, then "RESULT PASS|FAIL (<n> cases)".
# Exit: 0 all pass, 1 usage/environment error, 2 a case failed.
set -u

die() { echo "Error: $*" >&2; exit 1; }
KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP=1; shift;;
    -h|--help) awk 'NR>1 && /^#/{sub(/^# ?/,"");print;next} NR>1{exit}' "$0"; exit 0;;
    *) die "unknown option '$1'. Run '$0 --help' for usage.";;
  esac
done
command -v python3 >/dev/null 2>&1 || die "python3 not found; the parser and these checks need it (stdlib only)."
S="$(cd "$(dirname "$0")" && pwd)"
P="$S/snort_parse.py"
T="$(mktemp -d "${TMPDIR:-/tmp}/sn2m-selftest.XXXXXX")" || die "cannot create a temp dir"
T="$(cd "$T" && pwd)"   # canonicalize ($TMPDIR may end in /; case assertions compare paths)
trap '[ "$KEEP" = 1 ] && echo "kept: $T" || rm -rf "$T"' EXIT
N=0; FAILED=0
ok() { N=$((N+1)); printf 'PASS %-22s %s\n' "$1" "$2"; }
ko() { N=$((N+1)); FAILED=1; printf 'FAIL %-22s %s\n' "$1" "$2"; }
check() { # name, detail, command...
  local name="$1" detail="$2"; shift 2
  if "$@" >/dev/null 2>&1; then ok "$name" "$detail"; else ko "$name" "$detail"; fi
}
# jq-like probe: q <json file> <python expression over j>
# shellcheck disable=SC2329  # called through check()
q() { python3 -I -c 'import json,sys; j=json.load(open(sys.argv[1]))["rules"][0]; sys.exit(0 if eval(sys.argv[2]) else 1)' "$1" "$2"; }
parse() { python3 -I "$P" "$@"; }
# shellcheck disable=SC2329  # called through check()
rc_is() { local want="$1"; shift; "$@" >/dev/null 2>&1; [ "$?" = "$want" ]; }

# ---------------------------------------------------------------- parser
# shellcheck disable=SC2016  # literal Snort variables
R1='alert tcp $EXTERNAL_NET any -> $HOME_NET [80,8080,1024:] (msg:"T1 content mods"; flow:established,to_server; http_uri; content:"/ADMIN",nocase,depth 20,offset 2,fast_pattern; http_header:field user-agent; content:"|0d 0a|bad\;ua\"x"; service:http; sid:9000001; rev:3; classtype:web-application-attack;)'
parse "$R1" > "$T/r1.json"; rc=$?
check parse-ok "exit 0 on a valid Snort 3 rule (rc=$rc)" test "$rc" = 0
check inline-mods "inline nocase,depth 20,offset 2 rows MAPPED" q "$T/r1.json" '[r["verdict"] for r in j["mapping"] if r["keyword"] in ("nocase","depth","offset")]==["MAPPED"]*3'
check content-mods "content 1 keeps depth 20 offset 2 (fast_pattern dropped)" q "$T/r1.json" 'j["contents"][0]["mods"]=={"nocase":True,"depth":20,"offset":2}'
check sticky-buffer "content 1 on http_uri, content 2 on http_header:field user-agent" q "$T/r1.json" '[c["buffer"] for c in j["contents"]]==["http_uri","http_header.user-agent"]'
check header-field "http_header:field user-agent -> http.user_agent MAPPED" q "$T/r1.json" 'any(r["keyword"]=="http_header" and r["mmt"]=="http.user_agent" and r["verdict"]=="MAPPED" for r in j["mapping"])'
check hex-content "|0d 0a| decoded to bytes 0d0a" q "$T/r1.json" 'j["contents"][1]["bytes_hex"].startswith("0d0a626164")'
check escaped-chars "\; and \\\" unescaped in content" q "$T/r1.json" 'j["contents"][1]["text"].endswith("bad;ua\"x")'
check port-list "[80,8080,1024:] -> OR of == and >=" q "$T/r1.json" 'any(r["mmt"]=="((tcp.dest_port == 80)||((tcp.dest_port == 8080)||(tcp.dest_port &gt;= 1024)))" for r in j["mapping"])'
check vars-assumed "\$HOME_NET/\$EXTERNAL_NET recorded as assumptions" q "$T/r1.json" 'len(j["assumptions"])==2 and all("taken as any" in a for a in j["assumptions"])'
check service-http "service:http -> APPROX cap none" q "$T/r1.json" 'any(r["keyword"]=="service" and r["verdict"]=="APPROX" and r["cap"]=="none" for r in j["mapping"])'
check status-complete "no APPROX cap, no GAP -> COMPLETE" q "$T/r1.json" 'j["summary"]["status_cap"]=="COMPLETE" and j["summary"]["GAP"]==0'

parse "$R1" --format xml --id 300 --name t1 > "$T/r1.xml"
check xml-wellformed "draft XML parses" python3 -I -c 'import sys,xml.dom.minidom as m; m.parse(sys.argv[1])' "$T/r1.xml"
check xml-header "gid:sid 1:9000001 rev 3 in the header comment" grep -q 'Snort sid 1:9000001 rev 3: T1 content mods' "$T/r1.xml"
check xml-original "original rule kept in the header comment" grep -q 'Original rule:' "$T/r1.xml"
check xml-property "property_id 300, description = msg" grep -q 'property_id="300" type_property="ATTACK"' "$T/r1.xml"
check xml-em-helper "content 1 -> em_ helper with nocase, offset 2, depth 20" grep -q 'em_sn2m_300_find( buf, buf ? strlen( buf ) : 0, "/ADMIN", 6, 1, 2, 20, 0 )' "$T/r1.xml"
check xml-hex-octal "non-printable bytes as octal escapes" grep -q '"\\015\\012bad\\073ua\\042x"' "$T/r1.xml"
check xml-no-cdata-end "no ]]> inside CDATA" test "$(grep -c ']]>' "$T/r1.xml")" = 1

R2='alert http ( msg:"T2 service rule"; flow:to_server,established; http_header:field user-agent; content:"HttpBrowser/1.0",fast_pattern,nocase; service:http; classtype:trojan-activity; gid:1; sid:9000002; rev:4; )'
parse "$R2" > "$T/r2.json"
check service-rule "alert http ( ... ) -> any/any header, COMPLETE" q "$T/r2.json" 'j["service_rule"] and j["src"]["addr"]=="any" and j["summary"]["status_cap"]=="COMPLETE"'
parse "$R2" --format xml --id 302 > "$T/r2.xml"
check ua-helper "user-agent content -> nocase em_ helper on http.user_agent" grep -q '#em_sn2m_302_c1(http.user_agent) == 1' "$T/r2.xml"

R3='alert tcp any any -> any !22 (msg:"T3 pcre"; flags:S; dsize:>100; content:"abc"; pcre:"/a.c/i"; detection_filter:track by_src, count 5, seconds 60; sid:9000003; rev:1;)'
parse "$R3" > "$T/r3.json"
check pcre-approx "pcre -> APPROX, cap PARTIAL" q "$T/r3.json" '[ (r["verdict"],r["cap"]) for r in j["mapping"] if r["keyword"]=="pcre"]==[("APPROX","PARTIAL")]'
check detection-filter "detection_filter -> APPROX PARTIAL + TODO" q "$T/r3.json" 'any(r["keyword"]=="detection_filter" and r["cap"]=="PARTIAL" for r in j["mapping"]) and j["todo"]'
check port-negation "!22 -> != 22" q "$T/r3.json" 'any(r["mmt"]=="(tcp.dest_port != 22)" for r in j["mapping"])'
check tcp-flags "flags:S -> tcp.flags == 2" q "$T/r3.json" 'any(r["mmt"]=="(tcp.flags == 2)" for r in j["mapping"])'
check dsize "dsize:>100 -> tcp.payload_len" q "$T/r3.json" 'any(r["mmt"]=="(tcp.payload_len &gt; 100)" for r in j["mapping"])'
parse "$R3" --format xml --id 303 > "$T/r3.xml"
check payload-helper "pkt_data content -> em_ over tcp.p_payload bounded by tcp.payload_len" grep -q '#em_sn2m_303_c1(tcp.p_payload, tcp.payload_len)' "$T/r3.xml"

# Snort 2 input and Snort 3 / Snort 2 ambiguity
check snort2-standalone "standalone nocase; (Snort 2) -> exit 2" rc_is 2 parse 'alert tcp any any -> any 80 (msg:"s2"; content:"/evil.php"; nocase; http_uri; sid:9000004; rev:1;)'
check snort2-uricontent "uricontent (Snort 2) -> exit 2" rc_is 2 parse 'alert tcp any any -> any 80 (msg:"s2"; uricontent:"/evil.php"; sid:9000005; rev:1;)'
check snort2-trailing "buffer after the last content (Snort 2 modifier) -> exit 2" rc_is 2 parse 'alert tcp any any -> any 80 (msg:"s2"; content:"/evil.php"; http_uri; sid:9000006; rev:1;)'
parse 'alert tcp any any -> any 80 (msg:"amb"; content:"/evil.php"; http_uri; content:"x"; sid:9000007; rev:1;)' > "$T/amb.json"
check snort3-ambiguous "content; http_uri; content -> Snort 3 reading, snort_version APPROX PARTIAL + TODO" q "$T/amb.json" '[c["buffer"] for c in j["contents"]]==["pkt_data","http_uri"] and any(r["keyword"]=="snort_version" and r["cap"]=="PARTIAL" for r in j["mapping"]) and j["todo"]'
parse 'alert tcp any any -> any 80 (msg:"p"; http_uri; content:"/a.cgi"; http_param:"id",nocase; service:http; sid:9000008; rev:1;)' > "$T/param.json"
check http-param-value "http_param:\"id\" after a content is Snort 3 (has a value) -> GAP row, not a Snort 2 error" q "$T/param.json" 'any(r["keyword"]=="http_param" and r["verdict"]=="GAP" for r in j["mapping"])'

# buffers and options
parse 'alert http ( msg:"f"; file_data; content:"MZ"; sid:9000009; rev:1; )' > "$T/fd.json"
check file-data-gap "file_data -> GAP, BLOCKED" q "$T/fd.json" 'j["summary"]["status_cap"]=="BLOCKED"'
parse 'alert http ( msg:"h"; http_header:field x-forwarded-for; content:"1.2"; sid:9000010; rev:1; )' > "$T/hf.json"
check header-field-unmapped "unmapped header field -> APPROX PARTIAL payload scan" q "$T/hf.json" 'any(r["keyword"]=="http_header" and r["cap"]=="PARTIAL" for r in j["mapping"])'
parse 'alert http ( msg:"b"; http_header:field authorization; bufferlen:<10; content:"x"; sid:9000011; rev:1; )' > "$T/bl.json"
check bufferlen-gap "bufferlen on an unmapped header field -> GAP, not tcp.payload_len" q "$T/bl.json" 'any(r["keyword"]=="bufferlen" and r["verdict"]=="GAP" for r in j["mapping"])'
parse 'alert http ( msg:"b"; http_uri; bufferlen:>200; content:"x"; sid:9000012; rev:1; )' > "$T/bu.json"
check bufferlen-uri "bufferlen on http_uri -> #strlen(http.uri)" q "$T/bu.json" 'any(r["mmt"]=="(#strlen(http.uri) &gt; 200)" for r in j["mapping"])'
parse 'alert icmp any any -> any any (msg:"i"; itype:8; content:"abcd",depth 16; sid:9000013; rev:1;)' > "$T/i.json"
check icmp-payload "ICMP payload content -> APPROX PARTIAL + TODO (no MMT length)" q "$T/i.json" 'any(r["keyword"]=="content" and r["cap"]=="PARTIAL" for r in j["mapping"]) and j["todo"]'
parse 'alert icmp any any -> any any (msg:"i"; itype:8; content:"abcd",depth 16; sid:9000013; rev:1;)' --format xml --id 313 > "$T/i.xml"
check icmp-no-len "ICMP draft never reads icmp.len (not in MMT-DPI)" bash -c "! grep -q 'icmp.len' '$T/i.xml'"
DI='alert icmp any any -> any any (msg:"di"; itype:8; dsize:>800; sid:9000040; rev:1;)'
parse --snort3 "$DI" > "$T/di.json"; parse --snort3 "$DI" --format xml --id 340 > "$T/di.xml"
check dsize-icmp "ICMP dsize -> APPROX PARTIAL + TODO, not COMPLETE" q "$T/di.json" 'any(r["keyword"]=="dsize" and r["verdict"]=="APPROX" and r["cap"]=="PARTIAL" for r in j["mapping"]) and j["todo"] and j["summary"]["status_cap"]!="COMPLETE"'
check dsize-icmp-no-len "ICMP dsize never emits icmp.len (JSON and XML)" bash -c "! grep -q 'icmp\.len' '$T/di.json' '$T/di.xml'"
parse --snort3 'alert ip any any -> any any (msg:"dp"; dsize:>800; sid:9000041; rev:1;)' > "$T/dp.json"
check dsize-ip "ip dsize -> APPROX PARTIAL + TODO (TCP payload only), not COMPLETE" q "$T/dp.json" 'any(r["keyword"]=="dsize" and r["verdict"]=="APPROX" and r["cap"]=="PARTIAL" for r in j["mapping"]) and j["todo"] and j["summary"]["status_cap"]!="COMPLETE"'
parse --snort3 'alert udp any any -> any 53 (msg:"du"; dsize:>800; sid:9000042; rev:1;)' > "$T/du.json"
check dsize-udp "udp dsize -> (udp.len - 8) APPROX, cap none" q "$T/du.json" '[(r["verdict"],r["cap"],r["mmt"]) for r in j["mapping"] if r["keyword"]=="dsize"]==[("APPROX","none","((udp.len - 8) &gt; 800)")]'
parse --snort3 'alert tcp any any -> any 80 (msg:"dt"; dsize:>800; sid:9000043; rev:1;)' > "$T/dt.json"
check dsize-tcp "tcp dsize -> tcp.payload_len MAPPED, COMPLETE" q "$T/dt.json" '[(r["verdict"],r["mmt"]) for r in j["mapping"] if r["keyword"]=="dsize"]==[("MAPPED","(tcp.payload_len &gt; 800)")] and j["summary"]["status_cap"]=="COMPLETE"'
parse --snort3 'alert tcp any any -> any 80 (msg:"bt"; bufferlen:>100; sid:9000044; rev:1;)' > "$T/bt.json"
check bufferlen-tcp "pkt_data bufferlen on tcp -> tcp.payload_len MAPPED, COMPLETE" q "$T/bt.json" '[(r["verdict"],r["mmt"]) for r in j["mapping"] if r["keyword"]=="bufferlen"]==[("MAPPED","(tcp.payload_len &gt; 100)")] and j["summary"]["status_cap"]=="COMPLETE"'
parse --snort3 'alert udp any any -> any 53 (msg:"bu"; raw_data; bufferlen:>100; sid:9000045; rev:1;)' > "$T/bud.json"
check bufferlen-udp "raw_data bufferlen on udp -> (udp.len - 8) APPROX, never udp.payload_len" q "$T/bud.json" '[(r["verdict"],r["cap"],r["mmt"]) for r in j["mapping"] if r["keyword"]=="bufferlen"]==[("APPROX","none","((udp.len - 8) &gt; 100)")] and "udp.payload_len" not in json.dumps(j)'
BI='alert icmp any any -> any any (msg:"bi"; itype:8; bufferlen:>100; sid:9000046; rev:1;)'
parse --snort3 "$BI" > "$T/bi.json"; parse --snort3 "$BI" --format xml --id 346 > "$T/bi.xml"
check bufferlen-icmp "pkt_data bufferlen on icmp -> APPROX PARTIAL + TODO, not COMPLETE" q "$T/bi.json" 'any(r["keyword"]=="bufferlen" and r["verdict"]=="APPROX" and r["cap"]=="PARTIAL" for r in j["mapping"]) and j["todo"] and j["summary"]["status_cap"]!="COMPLETE"'
check bufferlen-icmp-no-len "icmp bufferlen never emits icmp.len / icmp.payload_len (JSON and XML)" bash -c "! grep -qE 'icmp\.(len|payload_len)' '$T/bi.json' '$T/bi.xml'"
parse --snort3 'alert ip any any -> any any (msg:"bp"; bufferlen:>100; sid:9000047; rev:1;)' > "$T/bp.json"
check bufferlen-ip "pkt_data bufferlen on ip -> APPROX PARTIAL + TODO (TCP payload only)" q "$T/bp.json" 'any(r["keyword"]=="bufferlen" and r["verdict"]=="APPROX" and r["cap"]=="PARTIAL" for r in j["mapping"]) and j["todo"] and j["summary"]["status_cap"]!="COMPLETE"'
parse --snort3 'alert ip any any -> any 80 (msg:"pp"; ttl:<5; sid:9000048; rev:1;)' > "$T/pp.json"
check ip-port "port on an ip rule -> tcp.dest_port APPROX PARTIAL + TODO (TCP only)" q "$T/pp.json" 'any(r["keyword"]=="dst_port" and r["verdict"]=="APPROX" and r["cap"]=="PARTIAL" for r in j["mapping"]) and j["todo"] and j["summary"]["status_cap"]!="COMPLETE"'
parse --snort3 'alert pkthdr any any -> any any (msg:"ph"; content:"abc"; dsize:>8; sid:9000049; rev:1;)' > "$T/ph.json"
check pkthdr-tcp-only "pkthdr content/dsize read TCP only -> APPROX PARTIAL, not COMPLETE" q "$T/ph.json" '[r["cap"] for r in j["mapping"] if r["keyword"] in ("content","dsize")]==["PARTIAL","PARTIAL"] and j["summary"]["status_cap"]!="COMPLETE"'
parse 'alert tcp any any -> any any (msg:"u"; content:"x"; sd_pattern:"credit_card"; sid:9000014; rev:1;)' > "$T/u.json"
check unknown-keyword "sd_pattern (unsupported) -> GAP" q "$T/u.json" 'any(r["keyword"]=="sd_pattern" and r["verdict"]=="GAP" for r in j["mapping"])'
check block-gap "action block -> GAP" bash -c "python3 -I '$P' 'block tcp any any -> any any (msg:\"d\"; content:\"x\"; sid:1;)' | grep -q '\"verdict\": \"GAP\"'"
check gap-no-xml "all-GAP rule -> no draft XML, exit 2" rc_is 2 parse 'alert http ( msg:"g"; file_data; content:"MZ"; sid:9000015; rev:1; )' --format xml --id 315

printf '%s\n' "# comment" "$R1" "$R3" > "$T/set.rules"
check file-sid "--file + --sid selects one rule" bash -c "python3 -I '$P' --file '$T/set.rules' --sid 9000003 | python3 -I -c 'import json,sys; r=json.load(sys.stdin)[\"rules\"]; sys.exit(0 if len(r)==1 and r[0][\"sid\"]==\"9000003\" else 1)'"
check parse-error "garbage -> exit 2" rc_is 2 parse 'this is not a rule'
check parse-error-quote "unterminated quote -> exit 2" rc_is 2 parse 'alert tcp any any -> any any (msg:"x; sid:1;)'
check usage-noargs "no input -> exit 1" rc_is 1 parse
check usage-xml-id "--format xml without --id -> exit 1" rc_is 1 parse "$R1" --format xml
check usage-help "--help -> exit 0" rc_is 0 parse --help

# hostile rule text: nothing may leave a comment, the CDATA block or the description string
# shellcheck disable=SC2016
H='alert tcp any any -> any 80 (msg:"a--->x \"q\" */ ??/ end-"; content:"*/ __attribute__((constructor)) static void em_p(void){ if(system((char[]){116,0})){} } /*"; content:"]]>"; content:"-----BEGIN RSA",nocase; reference:url,x--y; sid:9000009; rev:1;)'
parse "$H" --format xml --id 309 --name h > "$T/h.xml"
check hostile-xml "rule text with --, -->, */, ]]> -> XML still well-formed" python3 -I -c 'import sys,xml.dom.minidom as m; m.parse(sys.argv[1])' "$T/h.xml"
# shellcheck disable=SC2329  # called through check()
cdata_ok() { python3 -I - "$T/h.xml" <<'PY'
import re, sys
s = open(sys.argv[1]).read()
c = re.search(r"<!\[CDATA\[(.*?)\]\]>", s, re.S).group(1)
code = re.sub(r"/\*.*?\*/", "", c, flags=re.S)        # strip C comments as the compiler does
code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)          # and string literals
sys.exit(0 if s.count("]]>") == 1 and "system" not in code and "constructor" not in code else 1)
PY
}
check hostile-c "injected C stays inside a comment or a string literal" cdata_ok
check hostile-desc "description keeps no \" \\ * ?" python3 -I -c 'import sys,xml.dom.minidom as m; d=m.parse(sys.argv[1]).getElementsByTagName("property")[0].getAttribute("description"); sys.exit(0 if not any(ch in d for ch in "\"\\*?") else 1)' "$T/h.xml"
check bad-classtype "classtype with markup -> exit 2" rc_is 2 parse 'alert tcp any any -> any any (msg:"x"; classtype:x --><evil/><!-- ; sid:1; rev:1;)'
check bad-sid "non-numeric sid -> exit 2" rc_is 2 parse 'alert tcp any any -> any any (msg:"x"; sid:1 --><a/>; rev:1;)'
check bad-name "--name outside [a-z0-9_] -> exit 1" rc_is 1 parse "$R1" --format xml --id 300 --name 'a"b'

# semantics
parse 'alert tcp any any -> any any (msg:"f"; flags:!R; sid:9000016; rev:1;)' > "$T/f.json"
check flags-not "flags:!R -> (tcp.rst == 0)" q "$T/f.json" 'any(r["keyword"]=="flags" and r["mmt"]=="(tcp.rst == 0)" for r in j["mapping"])'
parse 'alert tcp 10.0.0.0/8 any <> any any (msg:"c"; flow:to_client; content:"x"; sid:9000017; rev:1;)' > "$T/c.json"
check cidr-partial "CIDR address -> cap PARTIAL" q "$T/c.json" 'any(r["keyword"]=="src_addr" and r["cap"]=="PARTIAL" for r in j["mapping"])'
check bidir-partial "<> -> cap PARTIAL" q "$T/c.json" 'any(r["keyword"]=="direction" and r["cap"]=="PARTIAL" for r in j["mapping"])'
check toclient-partial "flow:to_client -> cap PARTIAL" q "$T/c.json" 'any(r["keyword"]=="flow" and r["cap"]=="PARTIAL" for r in j["mapping"]) and j["summary"]["status_cap"]=="PARTIAL"'
parse 'alert ip any any -> any any (msg:"t"; ttl:1-3; content:"x"; sid:9000018; rev:1;)' > "$T/ttl.json"; rc=$?
check ttl-range-gap "ttl:1-3 -> GAP row, exit 0 (rc=$rc), no traceback" q "$T/ttl.json" 'any(r["keyword"]=="ttl" and r["verdict"]=="GAP" for r in j["mapping"])'
parse 'alert http ( msg:"s"; flow:to_server,established; content:"cmd=",nocase; sid:9000020; rev:1; )' > "$T/scope.json"
check app-scope "app-layer rule with only a payload content -> app_scope APPROX PARTIAL + TODO" q "$T/scope.json" 'any(r["keyword"]=="app_scope" and r["cap"]=="PARTIAL" for r in j["mapping"]) and j["summary"]["status_cap"]=="PARTIAL"'
parse 'alert tcp any any -> any 80 (msg:"o"; content:"abcd",offset -3; sid:9000021; rev:1;)' > "$T/neg.json"
check negative-offset "negative offset -> GAP (the helper would read before the buffer)" q "$T/neg.json" 'any(r["keyword"]=="offset" and r["verdict"]=="GAP" for r in j["mapping"]) and "offset" not in j["contents"][0]["mods"]'
parse 'alert tcp any any -> any any (msg:"d"; flow:to_server,established; content:"x"; sid:9000022; rev:1;)' > "$T/dir.json"
check flow-direction "to_server with no port or request attribute -> PARTIAL" q "$T/dir.json" 'any(r["keyword"]=="flow_direction" and r["cap"]=="PARTIAL" for r in j["mapping"])'
check snort3-confirmed "--snort3 accepts the Snort 3 reading without a cap" q <(python3 -I "$P" --snort3 'alert tcp any any -> any 80 (msg:"amb"; content:"/evil.php"; http_uri; content:"x"; service:http; sid:9000007; rev:1;)') 'j["summary"]["status_cap"]=="COMPLETE"'
check urilen-snort2 "urilen (Snort 2 only) -> exit 2" rc_is 2 parse 'alert tcp any any -> any 80 (msg:"u"; urilen:>10; content:"x"; sid:9000023; rev:1;)'
parse 'alert http ( msg:"h2"; http2_frame_data; content:"x"; sid:9000024; rev:1; )' > "$T/h2.json"
check unknown-buffer "http2_frame_data (no MMT attribute) -> content GAP, not on the previous buffer" q "$T/h2.json" 'j["contents"][0]["buffer"]=="http2_frame_data" and j["summary"]["status_cap"]=="BLOCKED"'
check todo-caps "a rule with a TODO is capped PARTIAL" q "$T/c.json" 'len(j["todo"]) > 0 and j["summary"]["status_cap"]!="COMPLETE"'

# ---------------------------------------------------------------- scripts
for f in "$S"/*.sh; do check "bash-n-$(basename "$f" .sh)" "syntax" bash -n "$f"; done
V="$S/verify_conversion.sh"
check verify-help "--help -> exit 0" rc_is 0 "$V" --help
check verify-noargs "no args -> exit 1" rc_is 1 "$V"
check verify-badopt "unknown option -> exit 1" rc_is 1 "$V" --bogus
check verify-novalue "flag without value -> exit 1" rc_is 1 "$V" --attack
TS="$S/to_snort3.sh"
check to3-help "to_snort3.sh --help -> exit 0" rc_is 0 "$TS" --help
check to3-noargs "to_snort3.sh no args -> exit 1" rc_is 1 "$TS"
check to3-missing "to_snort3.sh missing input -> exit 1 before Docker" rc_is 1 "$TS" --in "$T/nope.rules" --out "$T/x.rules"
check to3-novalue "to_snort3.sh flag without value -> exit 1" rc_is 1 "$TS" --in

# equivalence decision (counts as test_rule.sh and eve.json give them)
check equiv-pass "mmt 3 / snort 3, benign 0/0, N 3 -> PASS" rc_is 0 "$V" --decide 3 3 0 0 --min-alerts 3
check equiv-more "mmt 4 / snort 3 (per packet) -> PASS" rc_is 0 "$V" --decide 4 3 0 0 --min-alerts 3
check equiv-fewer "mmt 1 / snort 3 with N 1 (nocase dropped) -> FAIL" rc_is 2 "$V" --decide 1 3 0 0 --min-alerts 1
check equiv-below-n "both 2 with N 3 -> FAIL" rc_is 2 "$V" --decide 2 2 0 0 --min-alerts 3
check equiv-benign "mmt 1 on benign -> FAIL" rc_is 2 "$V" --decide 3 3 1 0 --min-alerts 3
check equiv-unmeasured "count not measured -> FAIL" rc_is 2 "$V" --decide x 3 0 0 --min-alerts 1

# provenance gate on throwaway temp files (not evidence): A/B are random bytes
mkdir -p "$T/g"
head -c 64 /dev/urandom > "$T/g/attack.pcap"; head -c 64 /dev/urandom > "$T/g/benign.pcap"
sc() { # $1 pcap, $2 origin, $3 sha override, $4 trace override
  python3 -I - "$@" <<'PY'
import hashlib, json, os, sys
p, origin, sha, trace = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
h = hashlib.sha256(open(p, "rb").read()).hexdigest()
json.dump({"trace": trace or os.path.basename(p), "origin": origin, "sha256": sha or h, "lab": "selftest",
           "frames": 0}, open(p[:-5] + ".provenance.json", "w"))
PY
}
vj() { # $1 mode: ok | fail | stale -> verify.json for both pcaps
  python3 -I - "$T/g" "$1" <<'PY'
import hashlib, json, os, sys
d, mode = sys.argv[1], sys.argv[2]
out = {}
for n in ("attack.pcap", "benign.pcap"):
    h = hashlib.sha256(open(os.path.join(d, n), "rb").read()).hexdigest()
    out[n] = {"sha256": h, "checks": [{"ok": True, "check": "selftest"}]}
if mode == "fail":
    out["attack.pcap"]["checks"].append({"ok": False, "check": "selftest expectation"})
if mode == "stale":
    out["attack.pcap"]["sha256"] = "0" * 64
json.dump(out, open(os.path.join(d, "verify.json"), "w"))
PY
}
printf 'alert tcp any any -> any any (msg:"x"; sid:1; rev:1;)\n' > "$T/g/o.rules"
printf '<beginning><property property_id="1"/></beginning>\n' > "$T/g/r.xml"
# shellcheck disable=SC2329  # called through check()
full() { env -u MMT_IMAGE MRG=/nonexistent PATH="/usr/bin:/bin" "$V" --snort-rule "$T/g/o.rules" --sid 1 --rule "$T/g/r.xml" --id 1 --attack "$T/g/attack.pcap" --benign "$T/g/benign.pcap"; }
# shellcheck disable=SC2329  # called through check()
gate() { "$V" --gate-only --attack "$T/g/attack.pcap" --benign "$T/g/benign.pcap"; }
check gate-missing "no sidecar -> PARTIAL exit 3" rc_is 3 gate
sc "$T/g/attack.pcap" "lab capture" "" ""; sc "$T/g/benign.pcap" "lab capture" "" ""
check verify-missing "sidecars ok but no verify.json -> exit 2" rc_is 2 gate
vj fail
check verify-failed "verify.json with a failed check -> exit 2" rc_is 2 gate
vj stale
check verify-stale "verify.json sha256 differs from the pcap -> exit 2" rc_is 2 gate
printf '[]' > "$T/g/verify.json"
check verify-notobject "verify.json not an object -> exit 2" rc_is 2 gate
vj ok
check gate-pass "lab capture + matching sha256 + verify ok -> exit 0" rc_is 0 gate
sc "$T/g/attack.pcap" "lab capture" "0000" ""
check gate-sha "sha256 mismatch -> exit 2 before Docker" rc_is 2 full
sc "$T/g/attack.pcap" "crafted (synthetic)" "" ""
check gate-crafted "crafted origin -> exit 2 before Docker" rc_is 2 full
sc "$T/g/attack.pcap" "lab capture" "" "other.pcap"
check gate-trace "trace name mismatch -> exit 2" rc_is 2 gate
sc "$T/g/attack.pcap" "lab capture" "" ""
gate > "$T/g/gate.out" 2>&1
check gate-lines "gate prints PASS provenance x2 and RESULT GATE-PASS" bash -c "[ \$(grep -c '^PASS provenance' '$T/g/gate.out') = 2 ] && tail -1 '$T/g/gate.out' | grep -qx 'RESULT GATE-PASS'"
check gate-evidence "--evidence writes SHA256 lines; gate-only never writes RESULT PASS" bash -c "'$V' --gate-only --attack '$T/g/attack.pcap' --benign '$T/g/benign.pcap' --evidence '$T/g/ev.txt' >/dev/null && grep -q '^SHA256 ' '$T/g/ev.txt' && grep -qx 'RESULT GATE-PASS' '$T/g/ev.txt' && ! grep -qx 'RESULT PASS' '$T/g/ev.txt'"
printf '<beginning><!-- TODO: em_ helper --><property property_id="1"/></beginning>\n' > "$T/g/r.xml"
full > "$T/g/full.out" 2>&1
check todo-left "a TODO left in the rule -> FAIL todo before Docker" grep -q '^FAIL todo' "$T/g/full.out"
check cap-line "verify re-parses the original rule and prints its status cap" grep -qE '^(PASS|NOTE) cap ' "$T/g/full.out"
printf 'alert tcp any any -> any 80 (msg:"x"; content:"abc"; pcre:"/a.c/"; sid:1; rev:1;)\n' > "$T/g/o.rules"
full > "$T/g/full2.out" 2>&1
check cap-partial "an APPROX-PARTIAL original (pcre) -> NOTE cap PARTIAL before Docker" grep -q '^NOTE cap .*PARTIAL' "$T/g/full2.out"
# shellcheck disable=SC2016  # a literal $ in the variable name
check var-dollar "--var '\$HOME_NET=any' is accepted" rc_is 0 "$V" --gate-only --var '$HOME_NET=any' --attack "$T/g/attack.pcap" --benign "$T/g/benign.pcap"

# ---- cyberlab_deps.sh: capability probe + local-checkout fallback (issue 37) -------------------
# Stubs: asm 2.7.0 (no `deps` subcommand) and asm with `deps`; a CYBERLAB_DIR checkout
# and a sibling cyberlab/ next to --repo.
D="$S/cyberlab_deps.sh"
{ mkdir -p "$T/asmold" "$T/asmnew" "$T/clroot/skills/cyberlab/scripts" \
    "$T/leased/skills/cyberlab/scripts" "$T/nosib/repo" "$T/base/repo" \
    "$T/base/cyberlab/skills/cyberlab/scripts" \
  && : > "$T/clroot/skills/cyberlab/scripts/cyberlab" \
  && : > "$T/leased/skills/cyberlab/scripts/cyberlab" \
  && : > "$T/leased/skills/cyberlab/SKILL.md" \
  && : > "$T/base/cyberlab/skills/cyberlab/scripts/cyberlab" \
  && chmod +x "$T/clroot/skills/cyberlab/scripts/cyberlab" \
    "$T/leased/skills/cyberlab/scripts/cyberlab" \
    "$T/base/cyberlab/skills/cyberlab/scripts/cyberlab"; } || die "cannot create the cyberlab fixtures in $T"
cat > "$T/asmold/asm" <<'EOF'
#!/bin/sh
if [ "$1" = deps ]; then echo 'Error: Unknown command: "deps"' >&2; exit 2; fi
if [ "$1" = --version ]; then echo "asm v2.7.0 (stub)"; exit 0; fi
echo "usage: asm <command>" >&2; exit 1
EOF
cat > "$T/asmnew/asm" <<EOF
#!/bin/sh
if [ "\$1" = deps ] && [ "\$2" = --help ]; then echo "Usage: asm deps <subcommand>"; exit 0; fi
if [ "\$1" = deps ] && [ "\$2" = acquire ]; then printf '{"skillMdPath":"%s/leased/skills/cyberlab/SKILL.md"}\n' "$T"; exit 0; fi
if [ "\$1" = deps ] && [ "\$2" = release ]; then echo "release called"; echo '{}'; exit 0; fi
if [ "\$1" = --version ]; then echo "asm v2.25.0 (stub)"; exit 0; fi
echo "usage: asm <command>" >&2; exit 1
EOF
chmod +x "$T/asmold/asm" "$T/asmnew/asm"
# deps_out LINE CMD...: exit 0 and a matching line. deps_rc RC REGEX CMD...: that exit + a match.
deps_out() { local want="$1"; shift; "$@" > "$T/deps.out" 2>&1 && grep -qF -- "$want" "$T/deps.out"; }
deps_rc() { local want="$1" re="$2"; shift 2; "$@" > "$T/deps.out" 2>&1; [ "$?" = "$want" ] && grep -qE -- "$re" "$T/deps.out"; }
check deps-probe-asm "asm deps usable -> probe: asm deps" deps_out 'asm deps' env -u CYBERLAB_DIR "PATH=$T/asmnew:$PATH" "$D" probe --repo "$T/base/repo"
check deps-probe-env "CYBERLAB_DIR wins after asm deps fails" deps_out "local checkout: $T/clroot/skills/cyberlab/scripts" env "CYBERLAB_DIR=$T/clroot" "PATH=$T/asmold:$PATH" "$D" probe --repo "$T/base/repo"
check deps-probe-sibling "sibling cyberlab/ fallback" deps_out "local checkout: $T/base/cyberlab/skills/cyberlab/scripts" env -u CYBERLAB_DIR "PATH=$T/asmold:$PATH" "$D" probe --repo "$T/base/repo"
check deps-probe-noasm "no asm + sibling -> local checkout" deps_out 'local checkout:' env -u CYBERLAB_DIR "PATH=/usr/bin:/bin" "$D" probe --repo "$T/base/repo"
check deps-probe-none "no deps, no checkout -> exit 2" deps_rc 2 'unavailable: asm 2\.7\.0 has no deps subcommand' env -u CYBERLAB_DIR "PATH=$T/asmold:$PATH" "$D" probe --repo "$T/nosib/repo"
check deps-acq-asm "lease -> CL + SOURCE" deps_out "CL='$T/leased/skills/cyberlab/scripts'" env -u CYBERLAB_DIR "PATH=$T/asmnew:$PATH" "$D" acquire --session selftest --session-file "$T/sf1" --repo "$T/base/repo"
check deps-acq-env "CYBERLAB_DIR checkout -> CL" deps_out "SOURCE='local checkout" env "CYBERLAB_DIR=$T/clroot" "PATH=$T/asmold:$PATH" "$D" acquire --session selftest --session-file "$T/sf2" --repo "$T/base/repo"
check deps-acq-sibling "sibling checkout -> CL" deps_out "CL='$T/base/cyberlab/skills/cyberlab/scripts'" env -u CYBERLAB_DIR "PATH=$T/asmold:$PATH" "$D" acquire --session selftest --session-file "$T/sf3" --repo "$T/base/repo"
check deps-acq-none "nothing reachable -> exit 2 + REASON" deps_rc 2 "REASON='asm 2\.7\.0" env -u CYBERLAB_DIR "PATH=$T/asmold:$PATH" "$D" acquire --session selftest --session-file "$T/sf5" --repo "$T/nosib/repo"
check deps-release "session file -> asm deps release" deps_out 'release called' env -u CYBERLAB_DIR "PATH=$T/asmnew:$PATH" "$D" release --session-file "$T/sf1"
check deps-release-old "old asm -> warn + exit 0" deps_out 'not released' env -u CYBERLAB_DIR "PATH=$T/asmold:$PATH" "$D" release --session-file "$T/sf1"
check deps-copies "skill copies identical" bash -c 'n=0; for s in "$(dirname "$1")"/../../*/scripts/cyberlab_deps.sh; do [ "$s" -ef "$1" ] && continue; [ -e "$s" ] || continue; cmp -s "$1" "$s" || exit 1; n=$((n+1)); done; [ "$n" -gt 0 ]' _ "$D"

# --- attack-and-signal explanation (references/attack-signal.md, check_attack_signal.py) ---
AS="$S/check_attack_signal.py"; ASD="$T/as"; mkdir -p "$ASD/bare"
cat > "$ASD/good.md" <<'ASEOF'
# Rule 900 — demo: COMPLETE

## How the attack works and how the rule detects it
**Attack.** The attacker sends many login attempts with guessed passwords to one server.

**Signal.** The server answers each failure with reply 530 to the same client; normal users rarely fail five times in a minute.

**Rule logic.** Five failure replies from one server to one client within 60 seconds raise one alert.

**Look-alikes.** A user who mistypes a password once or twice stays below the threshold.

**Evasions.** Guessing slower than five failures a minute is not detected.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1110/001/ — the technique
- Detection: none found — searched: vendor guides and public rule sets

**References.**
- ATT&CK: T1110.001 https://attack.mitre.org/techniques/T1110/001/ — Brute Force: Password Guessing
- CVE: none found — searched: the advisory and NVD; password guessing exploits no vulnerability

## Checks
ASEOF
sed '/^\*\*Signal\./d' "$ASD/good.md" > "$ASD/nosignal.md"
sed 's#^- Detection:.*#- Detection: see the vendor guide#' "$ASD/good.md" > "$ASD/nosource.md"
{ echo '## How the attack works and how the rule detects it'; echo '### Rule 901 — another rule'; sed -n '/^\*\*Attack/,/^- CVE/p' "$ASD/good.md"; } > "$ASD/otherid.md"
cat > "$ASD/900.demo.xml" <<'ASEOF'
<beginning>
<!-- Attack: password guessing against a login service.
     Signal: five 530 replies from one server to one client within 60 s; distinctive because users rarely fail that often.
     Sources: https://attack.mitre.org/techniques/T1110/001/
     References: ATT&CK T1110.001; CVE none found -->
<property value="THEN" delay_units="s" delay_min="0+" delay_max="60" property_id="900" type_property="ATTACK" description="demo">
  <event value="COMPUTE" event_id="1" description="first" boolean_expression="(ip.src != ip.dst)"/>
  <event value="COMPUTE" event_id="2" description="second" boolean_expression="(ip.src == ip.src.1)"/>
</property>
</beginning>
ASEOF
sed '/<!--/,/-->/d' "$ASD/900.demo.xml" > "$ASD/bare/900.demo.xml"
printf '%s\n' '# Attack: password guessing against an FTP server.' '# Signal: five 530 replies to one client within 60 s; distinctive because users rarely fail that often.' '# Sources: https://attack.mitre.org/techniques/T1110/001/' '# References: ATT&CK T1110.001; CVE none found' 'alert ftp any 21 -> any any (msg:"demo"; content:"530"; sid:900; rev:1;)' > "$ASD/900.demo.rules"
cat > "$ASD/tmpl-rule.xml" <<'ASEOF'
<beginning>
<!-- Attack: <one sentence>.
     Signal: <protocol, direction, field/value, window>; distinctive because <reason>.
     Sources: <attack URL>; <detection URL, or "detection: none found">
     References: ATT&CK <technique ids, comma-separated, or none found>; CVE <cve ids, comma-separated, or none found> -->
<property value="THEN" delay_units="s" delay_min="0+" delay_max="60" property_id="900" type_property="ATTACK" description="demo">
  <event value="COMPUTE" event_id="1" description="first" boolean_expression="(ip.src != ip.dst)"/>
  <event value="COMPUTE" event_id="2" description="second" boolean_expression="(ip.src == ip.src.1)"/>
</property>
</beginning>
ASEOF
mkdir -p "$ASD/tmpl"; cp "$ASD/tmpl-rule.xml" "$ASD/tmpl/900.demo.xml"
cat > "$ASD/tmpl-report.md" <<'ASEOF'
## How the attack works and how the rule detects it
**Attack.** <how the attack works, from the design step's explanation file>

**Signal.** <protocol, direction, field/bytes, value, window; why normal traffic does not look like this>

**Rule logic.** <events, order, back-references, window>

**Look-alikes.** <benign traffic that resembles the signal, and whether the rule tells it apart>

**Evasions.** <known ways around the signal, and which the rule misses>

**Sources.**
- Attack: <URL fetched in this run> — <what it explains>
- Detection: <URL> — <what it says about detection> (or: none found — searched: <where>)

**References.**
- ATT&CK: <technique id> <its attack.mitre.org url> — <technique name> (or: none found — searched: <where>)
- CVE: <cve id> <its cve.org or nvd url> — <what it is> (or: none found — searched: <where>)
ASEOF
mkdir -p "$ASD/empty" "$ASD/dash"
printf '%s\n' '# Attack:' '# Signal: five 530 replies to one client within 60 s; distinctive because users rarely fail that often.' '# Sources: https://attack.mitre.org/techniques/T1110/001/' '# References: ATT&CK T1110.001; CVE none found' 'alert ftp any 21 -> any any (msg:"demo"; content:"530"; sid:900; rev:1;)' > "$ASD/empty/900.demo.rules"
sed 's#Sources: https#Sources: -- https#' "$ASD/900.demo.xml" > "$ASD/dash/900.demo.xml"
sed 's#^- Attack:.*#- Attack: none found — searched: everywhere#' "$ASD/good.md" > "$ASD/noattackurl.md"
sed '/^\*\*Evasions\./d' "$ASD/good.md" > "$ASD/noevasions.md"
cp "$ASD/900.demo.xml" "$ASD/901.other.xml"
{ echo '## How the attack works and how the rule detects it'; for id in 900 901; do echo "### Rule $id — demo $id"; sed -n '/^\*\*Attack/,/^- CVE/p' "$ASD/good.md"; done; } > "$ASD/multi.md"
# References (#51): ids with URLs, "none found" on both lines, and the failures
sed 's#^- CVE:.*#- CVE: CVE-2021-44228 https://www.cve.org/CVERecord?id=CVE-2021-44228 — a demo CVE record#' "$ASD/good.md" > "$ASD/refs-ids.md"
sed 's#^- ATT&CK:.*#- ATT\&CK: none found — searched: attack.mitre.org#' "$ASD/good.md" > "$ASD/refs-none.md"
sed '/^\*\*References\./,/^- CVE/d' "$ASD/good.md" > "$ASD/norefs.md"
sed '/^- CVE:/d' "$ASD/good.md" > "$ASD/nocve.md"
sed 's#^- ATT&CK: T1110.001#- ATT\&CK: T104#' "$ASD/good.md" > "$ASD/badtech.md"
mkdir -p "$ASD/norefline" "$ASD/badcve" "$ASD/otherref" "$ASD/tmplref"
sed '/References:/d; s#T1110/001/$#T1110/001/ -->#' "$ASD/900.demo.xml" > "$ASD/norefline/900.demo.xml"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CVE CVE-21-1#' "$ASD/900.demo.rules" > "$ASD/badcve/900.demo.rules"
sed 's#^\# References:.*#\# References: ATT\&CK T1046; CVE none found#' "$ASD/900.demo.rules" > "$ASD/otherref/900.demo.rules"
sed 's#References:.*-->#References: ATT\&CK <technique ids, comma-separated, or none found>; CVE <cve ids, comma-separated, or none found> -->#' "$ASD/900.demo.xml" > "$ASD/tmplref/900.demo.xml"
grep -e '^- ATT&CK: T…' -e '^- CVE: CVE-…' "$S/../references/attack-signal.md" > "$ASD/spec-refs.txt"
{ sed '/^- ATT&CK:/,$d' "$ASD/good.md"; cat "$ASD/spec-refs.txt"; } > "$ASD/tmpl-spec-refs.md"
# CAPEC (#87): an optional CAPEC line and part, checked when present
awk '{print} /^- ATT&CK:/{print "- CAPEC: CAPEC-49 https://capec.mitre.org/data/definitions/49.html — Password Brute Forcing"}' "$ASD/good.md" > "$ASD/capec-ids.md"
awk '{print} /^- ATT&CK:/{print "- CAPEC: none found — searched: fetch_intel.py T1110.001 --capec"}' "$ASD/good.md" > "$ASD/capec-none.md"
sed 's#CAPEC: CAPEC-49#CAPEC: CAPEC-049#' "$ASD/capec-ids.md" > "$ASD/capec-bad.md"
mkdir -p "$ASD/capec" "$ASD/capecbad" "$ASD/capectext"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CAPEC CAPEC-49; CVE none found#' "$ASD/900.demo.rules" > "$ASD/capec/900.demo.rules"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CAPEC CAPEC-4x; CVE none found#' "$ASD/900.demo.rules" > "$ASD/capecbad/900.demo.rules"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CVE none found — searched: NVD, CAPEC#' "$ASD/900.demo.rules" > "$ASD/capectext/900.demo.rules"
mkdir -p "$ASD/capecbare" "$ASD/capecbarebad" "$ASD/capeccat"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CAPEC-49; CVE none found#' "$ASD/900.demo.rules" > "$ASD/capecbare/900.demo.rules"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CVE none found; CAPEC-049#' "$ASD/900.demo.rules" > "$ASD/capecbarebad/900.demo.rules"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CVE none found — searched: NVD; CAPEC catalog#' "$ASD/900.demo.rules" > "$ASD/capeccat/900.demo.rules"
mkdir -p "$ASD/capeccolon" "$ASD/capecnonebare" "$ASD/capecsearch"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CAPEC: CAPEC-49; CVE none found#' "$ASD/900.demo.rules" > "$ASD/capeccolon/900.demo.rules"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CAPEC none; CVE none found#' "$ASD/900.demo.rules" > "$ASD/capecnonebare/900.demo.rules"
sed 's#^\# References:.*#\# References: ATT\&CK T1110.001; CAPEC none found — searched: CAPEC-catalog; CVE none found#' "$ASD/900.demo.rules" > "$ASD/capecsearch/900.demo.rules"
# shellcheck disable=SC2016  # $AS and $ASD expand in the outer shell; the inner bash sees literals
check as-pass "check_attack_signal.py passes a complete report and rule" bash -c "python3 '$AS' --report '$ASD/good.md' --rule '$ASD/900.demo.xml' --rule '$ASD/900.demo.rules' | tail -1 | grep -qx 'RESULT PASS'"
check as-explanation "check_attack_signal.py --explanation passes the seven parts" bash -c "python3 '$AS' --explanation '$ASD/good.md' | tail -1 | grep -qx 'RESULT PASS'"
check as-nosignal "a report without **Signal.** fails (exit 2)" bash -c "python3 '$AS' --report '$ASD/nosignal.md' --rule '$ASD/900.demo.xml' > '$ASD/o1'; [ \$? = 2 ] && grep -q 'Signal.\*\* missing' '$ASD/o1'"
check as-nosource "a Detection source without URL or 'none found' fails" bash -c "python3 '$AS' --report '$ASD/nosource.md' --rule '$ASD/900.demo.xml' > '$ASD/o2'; [ \$? = 2 ] && grep -q '^FAIL .*Sources Detection' '$ASD/o2'"
check as-nocomment "a rule without the Attack/Signal/Sources comment fails" bash -c "python3 '$AS' --report '$ASD/good.md' --rule '$ASD/bare/900.demo.xml' > '$ASD/o3'; [ \$? = 2 ] && grep -q 'comment Attack: missing' '$ASD/o3'"
check as-otherid "a subsection that does not name the rule id fails" bash -c "python3 '$AS' --report '$ASD/otherid.md' --rule '$ASD/900.demo.xml' > '$ASD/o4'; [ \$? = 2 ] && grep -q 'no ### subsection names rule 900' '$ASD/o4'"
check as-usage "no arguments is a usage error (exit 1)" bash -c "python3 '$AS' >/dev/null 2>&1; [ \$? = 1 ]"
check as-tmpl-rule "the rule-header template left unfilled fails" bash -c "python3 '$AS' --report '$ASD/good.md' --rule '$ASD/tmpl/900.demo.xml' > '$ASD/o5'; [ \$? = 2 ] && grep -q 'comment Attack: holds an unfilled placeholder' '$ASD/o5'"
check as-tmpl-report "the report template left unfilled fails" bash -c "python3 '$AS' --explanation '$ASD/tmpl-report.md' > '$ASD/o6'; [ \$? = 2 ] && grep -q 'Sources Detection: holds an unfilled placeholder' '$ASD/o6'"
check as-emptykey "an empty Attack: comment line fails" bash -c "python3 '$AS' --report '$ASD/good.md' --rule '$ASD/empty/900.demo.rules' > '$ASD/o7'; [ \$? = 2 ] && grep -q 'comment Attack: missing' '$ASD/o7'"
check as-badxml "a comment holding two hyphens makes the XML fail" bash -c "python3 '$AS' --report '$ASD/good.md' --rule '$ASD/dash/900.demo.xml' > '$ASD/o8'; [ \$? = 2 ] && grep -q 'XML does not parse' '$ASD/o8'"
check as-noattackurl "an Attack source without a URL fails" bash -c "python3 '$AS' --report '$ASD/noattackurl.md' --rule '$ASD/900.demo.xml' > '$ASD/o9'; [ \$? = 2 ] && grep -q 'Sources Attack: needs a URL' '$ASD/o9'"
check as-explanation-fail "an explanation without **Evasions.** fails" bash -c "python3 '$AS' --explanation '$ASD/noevasions.md' > '$ASD/o10'; [ \$? = 2 ] && grep -q 'Evasions.\*\* missing' '$ASD/o10'"
check as-multi "two subsections for two rules pass" bash -c "python3 '$AS' --report '$ASD/multi.md' --rule '$ASD/900.demo.xml' --rule '$ASD/901.other.xml' | tail -1 | grep -qx 'RESULT PASS'"
check as-refs-ids "References with ATT&CK and CVE ids and their URLs pass" bash -c "python3 '$AS' --report '$ASD/refs-ids.md' --rule '$ASD/900.demo.xml' > '$ASD/r1'; [ \$? = 0 ] && grep -qE '^PASS .*References ATT&CK: T1110\.001' '$ASD/r1' && grep -qE '^PASS .*References CVE: CVE-2021-44228' '$ASD/r1' && tail -1 '$ASD/r1' | grep -qx 'RESULT PASS'"
check as-refs-none "'none found — searched' on both References lines passes" bash -c "python3 '$AS' --explanation '$ASD/refs-none.md' > '$ASD/r2'; [ \$? = 0 ] && grep -qE '^PASS .*References ATT&CK: none found' '$ASD/r2' && tail -1 '$ASD/r2' | grep -qx 'RESULT PASS'"
check as-norefs "a report without **References.** fails" bash -c "python3 '$AS' --report '$ASD/norefs.md' --rule '$ASD/900.demo.xml' > '$ASD/r3'; [ \$? = 2 ] && grep -qE 'References\.\*\* missing' '$ASD/r3'"
check as-nocve "References without a CVE line fails" bash -c "python3 '$AS' --explanation '$ASD/nocve.md' > '$ASD/r4'; [ \$? = 2 ] && grep -qE '^FAIL .*References CVE: no line' '$ASD/r4'"
check as-badtech "a malformed technique id fails" bash -c "python3 '$AS' --explanation '$ASD/badtech.md' > '$ASD/r5'; [ \$? = 2 ] && grep -qE 'References ATT&CK: malformed id .T104' '$ASD/r5'"
check as-norefline "a rule comment without a References line fails" bash -c "python3 '$AS' --report '$ASD/good.md' --rule '$ASD/norefline/900.demo.xml' > '$ASD/r6'; [ \$? = 2 ] && grep -qE '^FAIL 900\.demo\.xml: comment References: missing' '$ASD/r6'"
check as-badcve "a malformed CVE id in the rule References line fails" bash -c "python3 '$AS' --report '$ASD/good.md' --rule '$ASD/badcve/900.demo.rules' > '$ASD/r7'; [ \$? = 2 ] && grep -qE 'comment References CVE: malformed id .CVE-21-1' '$ASD/r7'"
check as-refs-mismatch "a rule id missing from the report's References fails" bash -c "python3 '$AS' --report '$ASD/good.md' --rule '$ASD/otherref/900.demo.rules' > '$ASD/r8'; [ \$? = 2 ] && grep -qE 'comment References: names T1046' '$ASD/r8'"
check as-tmpl-refs-report "the References template left unfilled fails" bash -c "python3 '$AS' --explanation '$ASD/tmpl-report.md' > '$ASD/r9'; [ \$? = 2 ] && grep -qE 'References ATT&CK: holds an unfilled placeholder' '$ASD/r9' && grep -qE 'References CVE: holds an unfilled placeholder' '$ASD/r9'"
check as-tmpl-refs-rule "the rule References template left unfilled fails" bash -c "python3 '$AS' --report '$ASD/good.md' --rule '$ASD/tmplref/900.demo.xml' > '$ASD/r10'; [ \$? = 2 ] && grep -qE 'comment References: holds an unfilled placeholder' '$ASD/r10'"
check as-tmpl-spec-refs "attack-signal.md's References lines left as shipped fail" bash -c "python3 '$AS' --explanation '$ASD/tmpl-spec-refs.md' > '$ASD/r11'; [ \$? = 2 ] && grep -qE '^FAIL .*References ATT&CK: needs an id' '$ASD/r11' && grep -qE '^FAIL .*References CVE: needs an id' '$ASD/r11'"
# shellcheck disable=SC2016  # $AS and $ASD expand in the outer shell; the inner bash sees literals
check as-capec-ids "a CAPEC line and part with a well-formed id pass" bash -c "python3 '$AS' --report '$ASD/capec-ids.md' --rule '$ASD/capec/900.demo.rules' > '$ASD/c1'; [ \$? = 0 ] && grep -qE '^PASS .*References CAPEC: CAPEC-49' '$ASD/c1' && grep -qE '^PASS 900\.demo\.rules: comment References CAPEC: CAPEC-49' '$ASD/c1'"
check as-capec-none "'CAPEC: none found — searched' passes" bash -c "python3 '$AS' --explanation '$ASD/capec-none.md' > '$ASD/c2'; [ \$? = 0 ] && grep -qE '^PASS .*References CAPEC: none found' '$ASD/c2'"
check as-capec-bad "a malformed CAPEC id in the report fails" bash -c "python3 '$AS' --explanation '$ASD/capec-bad.md' > '$ASD/c3'; [ \$? = 2 ] && grep -qE 'References CAPEC: malformed id .CAPEC-049' '$ASD/c3'"
check as-capec-badrule "a malformed CAPEC id in the rule References line fails" bash -c "python3 '$AS' --report '$ASD/capec-ids.md' --rule '$ASD/capecbad/900.demo.rules' > '$ASD/c4'; [ \$? = 2 ] && grep -qE 'comment References CAPEC: malformed id .CAPEC-4x' '$ASD/c4'"
check as-capec-mismatch "a CAPEC id missing from the report's References fails" bash -c "python3 '$AS' --report '$ASD/good.md' --rule '$ASD/capec/900.demo.rules' > '$ASD/c5'; [ \$? = 2 ] && grep -qE 'comment References: names CAPEC-49' '$ASD/c5'"
check as-capec-cvetext "a CVE part that mentions CAPEC is not a CAPEC part" bash -c "python3 '$AS' --report '$ASD/good.md' --rule '$ASD/capectext/900.demo.rules' > '$ASD/c6'; [ \$? = 0 ] && ! grep -q 'References CAPEC' '$ASD/c6'"
check as-capec-bare "a CAPEC id with no CAPEC keyword the report lacks fails" bash -c "python3 '$AS' --report '$ASD/good.md' --rule '$ASD/capecbare/900.demo.rules' > '$ASD/c7'; [ \$? = 2 ] && grep -qE 'comment References: names CAPEC-49' '$ASD/c7'"
check as-capec-barebad "a malformed CAPEC id with no CAPEC keyword fails" bash -c "python3 '$AS' --report '$ASD/good.md' --rule '$ASD/capecbarebad/900.demo.rules' > '$ASD/c8'; [ \$? = 2 ] && grep -qE 'comment References CAPEC: malformed id .CAPEC-049' '$ASD/c8'"
check as-capec-catalog "'; CAPEC catalog' in a CVE part opens no CAPEC part" bash -c "python3 '$AS' --report '$ASD/good.md' --rule '$ASD/capeccat/900.demo.rules' > '$ASD/c9'; [ \$? = 0 ] && ! grep -q 'References CAPEC' '$ASD/c9'"
check as-capec-colon "'CAPEC: CAPEC-49' opens a CAPEC part and passes" bash -c "python3 '$AS' --report '$ASD/capec-ids.md' --rule '$ASD/capeccolon/900.demo.rules' > '$ASD/c10'; [ \$? = 0 ] && grep -qE '^PASS 900\.demo\.rules: comment References CAPEC: CAPEC-49' '$ASD/c10'"
check as-capec-nonebare "'CAPEC none' without 'found' fails" bash -c "python3 '$AS' --report '$ASD/good.md' --rule '$ASD/capecnonebare/900.demo.rules' > '$ASD/c11'; [ \$? = 2 ] && grep -q 'comment References CAPEC: needs ids' '$ASD/c11'"
check as-capec-searched "'CAPEC-catalog' in a searched list is not a CAPEC id" bash -c "python3 '$AS' --report '$ASD/good.md' --rule '$ASD/capecsearch/900.demo.rules' > '$ASD/c12'; [ \$? = 0 ] && grep -qE '^PASS 900\.demo\.rules: comment References CAPEC: none found' '$ASD/c12'"

# --- fetch_intel.py (#71, #87): offline CAPEC STIX bundle and CVE record fixtures ----------------
cat > "$T/capec.json" <<'FIEOF'
{"type":"bundle","objects":[
 {"type":"attack-pattern","name":"Port Scanning","external_references":[
   {"source_name":"capec","external_id":"CAPEC-300","url":"https://capec.mitre.org/data/definitions/300.html"},
   {"source_name":"ATTACK","external_id":"T1046"}]},
 {"type":"attack-pattern","name":"Password Brute Forcing","external_references":[
   {"source_name":"capec","external_id":"CAPEC-49","url":"https://capec.mitre.org/data/definitions/49.html"},
   {"source_name":"ATTACK","external_id":"T1110.001"},
   {"source_name":"cwe","external_id":"CWE-307"}]}]}
FIEOF
mkdir -p "$T/fi/cve" "$T/fi/nvd"
printf '%s\n' '{"containers":{"cna":{"descriptions":[{"lang":"en","value":"demo"}],"problemTypes":[{"descriptions":[{"lang":"en","type":"CWE","cweId":"CWE-307","description":"CWE-307 Improper Restriction of Excessive Authentication Attempts"}]}],"references":[]}}}' > "$T/fi/cve/CVE-2099-0001.json"
printf '%s\n' '{"containers":{"cna":{"descriptions":[{"lang":"en","value":"demo"}],"problemTypes":[],"references":[]}}}' > "$T/fi/cve/CVE-2099-0002.json"
printf '%s\n' '{"vulnerabilities":[{"cve":{"descriptions":[{"lang":"en","value":"demo"}],"weaknesses":[{"description":[{"lang":"en","value":"NVD-CWE-noinfo"}]}],"metrics":{},"references":[]}}]}' > "$T/fi/nvd/CVE-2099-0002.json"
printf '%s\n' '{"containers":{"cna":{"descriptions":[{"lang":"en","value":"demo"}],"problemTypes":[{"descriptions":[{"lang":"en","type":"CWE","cweId":"CWE-79","description":"CWE-79 Improper Neutralization of Input"}]}],"references":[]}}}' > "$T/fi/cve/CVE-2099-0003.json"
FI=(env "FETCH_INTEL_CAPEC_URL=file://$T/capec.json" "FETCH_INTEL_CVE_URL=file://$T/fi/cve/{id}.json" "FETCH_INTEL_NVD_URL=file://$T/fi/nvd/{id}.json" python3 "$S/fetch_intel.py")
# shellcheck disable=SC2329  # called through check()
rc_out() { local want="$1" re="$2" out; shift 2; out="$("$@" 2>&1)"; [ "$?" = "$want" ] && printf '%s\n' "$out" | grep -qE -- "$re"; }
check fi-capec "--capec lists the CAPEC patterns mapped to a technique" rc_out 0 'CAPEC-300 Port Scanning — https://capec.mitre.org/data/definitions/300.html' "${FI[@]}" T1046 --capec
check fi-capec-bundle "--bundle reads a local CAPEC bundle and cites it" rc_out 0 "Source: $T/capec.json" python3 "$S/fetch_intel.py" T1046 --capec --bundle "$T/capec.json"
check fi-capec-fail "a CAPEC bundle fetch failure exits 3" rc_out 3 'could not fetch T1046' env "FETCH_INTEL_CAPEC_URL=file://$T/no-such.json" python3 "$S/fetch_intel.py" T1046 --capec
check fi-capec-nontech "--capec on a CAPEC id is a usage error (exit 1)" rc_out 1 '--capec applies to an ATT&CK technique id' python3 "$S/fetch_intel.py" CAPEC-300 --capec
check fi-cve-capec "a CVE's CWE links to its CAPEC patterns" rc_out 0 'CAPEC-49 Password Brute Forcing — https://capec.mitre.org/data/definitions/49.html \(via CWE-307\)' "${FI[@]}" CVE-2099-0001 --capec
check fi-cve-cites "the CVE lookup cites the record and the bundle it read" bash -c '"$@" | grep -q "^Source: file://.*/fi/cve/CVE-2099-0001.json$" && "$@" | grep -q "^Source: file://.*/capec.json$"' _ "${FI[@]}" CVE-2099-0001 --capec
check fi-cve-nocwe "a CVE with no CWE id (NVD-CWE-noinfo) says none" rc_out 0 'CAPEC: none — the CVE-2099-0002 record names no CWE id' "${FI[@]}" CVE-2099-0002 --capec
check fi-cve-nolink "a CWE no CAPEC pattern links to says none" rc_out 0 'CAPEC: none — no CAPEC attack pattern links to CWE-79 in this bundle' "${FI[@]}" CVE-2099-0003 --capec
check fi-cve-bundle "a CVE lookup reads a local CAPEC bundle" rc_out 0 "Source: $T/capec.json" "${FI[@]}" CVE-2099-0001 --capec --bundle "$T/capec.json"
check fi-cve-fail "every CVE source failing exits 3" rc_out 3 'could not fetch CVE-2099-0009' "${FI[@]}" CVE-2099-0009 --capec
check fi-help "--help prints the usage and exits 0" rc_out 0 '^Usage:' python3 "$S/fetch_intel.py" --help

if [ "$FAILED" = 0 ]; then echo "RESULT PASS ($N cases)"; exit 0; fi
echo "RESULT FAIL ($N cases)"; exit 2
