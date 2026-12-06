#!/usr/bin/env bash
# #134 engine-limit measurements on the DGX (arm64), run from ~/experiments/us26-improve/skills/.
# Traces: copies by exact name of ~/experiments/attack-us26-b3/traces/{samba-ad,caldera-http,g3-faketls} (lab traces
# of US26 batch 3, cyberlab provenance and verify.json kept). Every container carries the label
# us26-improve-skills=1 (scripts/srg_docker.sh) and at most 4 run at once.
set -u
cd "$(dirname "$0")"
W="$PWD"; SN="$W/skills/snort-rule-generator/scripts"; SU="$W/skills/suricata-rule-generator/scripts"
B="$W/examples/2026-12-06-engine-limits-us26"; L="$B/evidence/limits"; T="$W/traces"
export SRG_DOCKER_LABEL=us26-improve-skills=1 SRG_MAX_CONTAINERS=4 SRG_SLOT_DIR="$W/.slots"
O="$W/out"; mkdir -p "$O"
step() { echo; echo "### $*"; }
count() { "$1/$2" count --alerts "$3" --sid "$4"; }

step "versions"; "$SN/snort.sh" info; "$SU/suricata.sh" info
step "T1 snort 1096010 winreg SetValue fallback"
"$SN/test_rule.sh" --rule "$B/rules-snort/1096010.winreg_setvalue_raw_dcerpc.rules" --sid 1096010 \
  --attack "$T/samba-ad/winreg-modify.pcap" --benign "$T/samba-ad/winreg-query.pcap" --benign "$T/samba-ad/benign.pcap" --benign "$T/samba-ad/dcshadow.pcap"
step "T2 snort 1096015 DRSUAPI ReplicaAdd fallback"
"$SN/test_rule.sh" --rule "$B/rules-snort/1096015.drsuapi_replica_add_raw_dcerpc.rules" --sid 1096015 \
  --attack "$T/samba-ad/dcshadow.pcap" --benign "$T/samba-ad/benign.pcap" --benign "$T/samba-ad/winreg-modify.pcap" --benign "$T/samba-ad/winreg-query.pcap"
step "T3 suricata 1097005 DRSUAPI ReplicaAdd fallback"
"$SU/test_rule.sh" --rule "$B/rules-suricata/1097005.drsuapi_replica_add_raw_dcerpc.rules" --sid 1097005 \
  --attack "$T/samba-ad/dcshadow.pcap" --benign "$T/samba-ad/benign.pcap" --benign "$T/samba-ad/winreg-modify.pcap" --benign "$T/samba-ad/winreg-query.pcap"
step "T4 suricata 1097003 URI + response body through a flowbits helper"
"$SU/test_rule.sh" --rule "$B/rules-suricata/1097003.caldera_tasking_response_flowbits.rules" --sid 1097003 \
  --attack "$T/caldera-http/caldera-beacon.pcap" --benign "$T/caldera-http/http-browse.pcap"
step "L1 snort dce_iface + dce_opnum on the authenticated winreg session (expect 0)"
"$SN/snort.sh" lint --rules "$L/snort-dce-winreg.rules" --log "$O/L1.lint.log" | grep -v "^ "; grep -E "WARNING" "$O/L1.lint.log" | head -3
"$SN/snort.sh" replay --rules "$L/snort-dce-winreg.rules" --pcap "$T/samba-ad/winreg-modify.pcap" --out "$O/L1"; "$SN/snort.sh" count --alerts "$O/L1/alert_json.txt"; for s in 1096901 1096905 1096906; do echo "alerts sid $s: $(count "$SN" snort.sh "$O/L1/alert_json.txt" $s)"; done
step "L2 snort dce_opnum list \"6,22\" and range \"6-8\""
"$SN/snort.sh" lint --rules "$L/snort-dce-opnum-list.rules" --log "$O/L2.log"; echo "exit $?"; grep -E "ERROR|FATAL" "$O/L2.log" | head -3
"$SN/snort.sh" lint --rules "$L/snort-dce-opnum-range.rules" --log "$O/L2r.log"; echo "exit $?"; grep -E "ERROR|FATAL" "$O/L2r.log" | head -3
step "L3 snort dce_iface + dce_opnum 5 on the sealed DRSUAPI session (expect 0)"
"$SN/snort.sh" replay --rules "$L/snort-dce-drsuapi.rules" --pcap "$T/samba-ad/dcshadow.pcap" --out "$O/L3"; for s in 1096903 1096908 1096909; do echo "alerts sid $s: $(count "$SN" snort.sh "$O/L3/alert_json.txt" $s)"; done
"$SN/snort.sh" probe "$T/samba-ad/dcshadow.pcap" dce_tcp dce_smb
"$SN/snort.sh" probe "$T/samba-ad/winreg-modify.pcap" dce_smb
step "L4 snort raw post-handshake TLS record on FakeTLS (expect > 0)"
"$SN/snort.sh" replay --rules "$L/snort-faketls-record.rules" --pcap "$T/g3-faketls/attack.pcap" --out "$O/L4"; echo "alerts sid 1096904: $(count "$SN" snort.sh "$O/L4/alert_json.txt" 1096904)"
step "L5 snort certificate buffers (expect none)"
"$SN/snort.sh" buffers 'cert|ssl|tls' ; echo "exit $?"
"$SN/snort.sh" module ssl | grep -iE "cert|sni" | head -5
step "L6 suricata dcerpc.iface + opnum 5 on the NTLM-authenticated DRSUAPI session (expect 0)"
"$SU/suricata.sh" replay --rules "$L/suricata-dcerpc-drsuapi.rules" --pcap "$T/samba-ad/dcshadow.pcap" --out "$O/L6"; echo "alerts sid 1097901: $(count "$SU" suricata.sh "$O/L6/eve.json" 1097901) sid 1097902: $(count "$SU" suricata.sh "$O/L6/eve.json" 1097902)"
python3 -I - "$O/L6/eve.json" <<'PY'
import json, sys
from collections import Counter
c = Counter()
for line in open(sys.argv[1]):
    e = json.loads(line)
    if e.get("event_type") == "dcerpc":
        d = e.get("dcerpc", {})
        c[(d.get("request") or "-", (d.get("req") or {}).get("opnum", "-"))] += 1
print("dcerpc events (request type, opnum):", dict(c))
PY
step "L7 suricata dcerpc.iface winreg + opnum 22 over SMB (the same keywords work on the winreg pipe)"
"$SU/suricata.sh" replay --rules "$L/suricata-dcerpc-winreg-smb.rules" --pcap "$T/samba-ad/winreg-modify.pcap" --out "$O/L7"; echo "alerts sid 1097903: $(count "$SU" suricata.sh "$O/L7/eve.json" 1097903)"
step "L8 suricata http.uri with a to_client file.data in one rule (expect lint FAIL)"
"$SU/suricata.sh" lint --rules "$L/suricata-uri-and-body.rules" --log "$O/L8.log"; echo "exit $?"; grep -iE "conflicting|error" "$O/L8.log" | head -3
step "L9 suricata raw post-handshake TLS record on FakeTLS (expect 0)"
"$SU/suricata.sh" replay --rules "$L/suricata-faketls-record.rules" --pcap "$T/g3-faketls/attack.pcap" --out "$O/L9"; echo "alerts sid 1097905: $(count "$SU" suricata.sh "$O/L9/eve.json" 1097905)"
step "M1 #133 on a real engine: Suricata batch-3 file with two alerting sids and a noalert helper (1092402, 1092403; helper 1092408)"
"$SU/test_rule.sh" --rule "$W/batch3/1092402.T1087.002-Account_Discovery-HTTP.rules" --sid 1092402,1092403 \
  --attack "$T/caldera-http/caldera-beacon.pcap" --benign "$T/caldera-http/http-browse.pcap" --benign "$T/samba-ad/benign.pcap"
step "M2 the same file with the response rule scoped to a trace (NOTE for the other sid)"
"$SU/test_rule.sh" --rule "$W/batch3/1092402.T1087.002-Account_Discovery-HTTP.rules" --sid 1092402,1092403 \
  --attack "$T/caldera-http/caldera-beacon.pcap" --attack "1092403=$T/caldera-http/caldera-beacon.pcap" --benign "$T/caldera-http/http-browse.pcap"
step "labels: containers started with us26-improve-skills=1 during this run"
echo "left running: $(docker ps -q --filter label=us26-improve-skills=1 | wc -l)"
