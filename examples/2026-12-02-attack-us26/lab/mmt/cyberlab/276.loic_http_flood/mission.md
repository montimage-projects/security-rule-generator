# Mission: LOIC HTTP flood against one web server, and normal browser page loads plus an upload to the same server, for MMT rule 276
- Scope: LOIC HTTP flooding (HTTPFlooder) against an nginx victim, for an mmt-security flood rule (issue #91, T1498.001 HTTP)
- Consumer: mmt-rule-generator (issue #91 attack-us26 benchmark): test_rule.sh --attack/--benign for rule 276, probe_attrs.sh on tcp.p_payload
- Protocol: HTTP/1.1 over TCP 80
- Standards: T1498.001 Network Denial of Service: Direct Network Flood (attack.mitre.org, fetched 2026-12-02); CAPEC-125 Flooding, CAPEC-482 TCP Flood, CAPEC-469 HTTP DoS (capec.mitre.org, fetched 2026-12-02); no CVE (a flood exploits nothing)
- Method: LOIC source, NewEraCracker/LOIC master src/HTTPFlooder.cs and src/Functions.cs RandomHttpHeader (https://github.com/NewEraCracker/LOIC) → a Python thread per LOIC thread repeats the C# loop: new connection, one GET with LOIC's exact header set and random Firefox 36-46 user agent, close, sleep Delay+1 ms. Departure: an emulator, not the WinForms binary; speed slider 20 instead of 0 so 1.5 s of flood stays under 1 MB
- Traces: attack.pcap — 10 emulated LOIC threads, about 450 GETs per second for 1.5 s, one TCP connection per GET; rule 276: 100 requests from one source to one server port within 1 s, fires
- Traces: benign.pcap — 6 page loads of 31 requests over 6 keep-alive connections, 0.8 s apart, then one 300 KB upload; rule 276 stays silent (under 100 requests per second)
- Generator: lab — the rule counts requests per second, so it needs a real TCP stack and a real server
- Server/client: nginx:1.27-alpine victim (returns 200 to everything); python:3.12-slim generator running loic_emu.py (stdlib)
- Destination: ~/experiments/attack-us26-rulegen/mmt/labs/276.loic_http_flood (named by the requester); pcaps copied to lab/mmt/pcap/ of the example bundle
- Out of scope: LOIC's slowLOIC and ReCoil modes, LOIC versions older than NewEraCracker's 2016 rewrite

## Log
- 2026-12-02: issue #91 T1498.001 HTTP flood rule 276 needs LOIC HTTP traces → attack.pcap, benign.pcap
