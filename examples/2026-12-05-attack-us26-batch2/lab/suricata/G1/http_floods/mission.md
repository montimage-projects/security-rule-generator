# Mission: application-layer HTTP DoS lab captures for Suricata detection
- Scope: slowloris (gkbrk), slowhttptest (shekyan), GoldenEye (jseidl), HULK (grafov) HTTP floods against one nginx victim on a TEST-NET /27; T1499.002 (slow) and T1499.003 (application exhaustion).
- Consumer: security-rule-generator Suricata rules; test_rule.sh + suricata.sh probe http.
- Protocol: cleartext HTTP/1.1 on TCP 80.
- Standards: ATT&CK T1499.002 Service Exhaustion Flood (slowloris, slowhttptest), T1499.003 Application Exhaustion Flood (GoldenEye, HULK) (chosen by description); CWE-400; CAPEC-469/CAPEC-488/CAPEC-125.
- Method: each tool run for a bounded time (12-22 s) at pinned versions (debian pkg slowhttptest 1.8.2; gkbrk/jseidl/grafov pinned commits). Short, capture-safe.
- Tool modes: slowloris, slowhttptest (-H slow-headers), goldeneye, hulk traced; benign ordinary GETs.
- Traces: slowloris.pcap, slowhttptest.pcap, goldeneye.pcap, hulk.pcap, benign.pcap.
- Generator: lab - real tool timing/framing and a real nginx victim.
- Server/client: nginx:1.27-alpine victim (pinned @sha256); g1suri-dosgen generator image.
- Stand-ins: 198.51.100.2 victim, 198.51.100.3 generator.
- Destination: skills repo labs/ (sids 1092103, 1092104, 1092114, 1092115).
- Out of scope: non-lab targets, egress, rates that drop capture packets, tuning on eval captures.

## Log
- 2026-12-05: HTTP flood modes for suricata-G1 (issue #91 batch 2)
