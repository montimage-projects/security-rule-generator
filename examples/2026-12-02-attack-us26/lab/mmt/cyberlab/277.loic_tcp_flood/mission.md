# Mission: LOIC TCP flood against one server port, and normal browser page loads plus an upload to the same server, for MMT rules 277 and 278
- Scope: LOIC TCP flooding (XXPFlooder, TCP mode) against an nginx victim on port 80, for mmt-security flood rules (issue #91, T1498.001 TCP)
- Consumer: mmt-rule-generator (issue #91 attack-us26 benchmark): test_rule.sh --attack/--benign for rules 277 and 278, probe_attrs.sh on tcp.p_payload tcp.payload_len
- Protocol: TCP 80 (raw text, not HTTP: LOIC writes its message into the socket)
- Standards: T1498.001 Network Denial of Service: Direct Network Flood (attack.mitre.org, fetched 2026-12-02); CAPEC-125 Flooding, CAPEC-482 TCP Flood, CAPEC-469 HTTP DoS (capec.mitre.org, fetched 2026-12-02); no CVE (a flood exploits nothing)
- Method: LOIC source, NewEraCracker/LOIC master src/XXPFlooder.cs and the frmMain.Designer.cs defaults (https://github.com/NewEraCracker/LOIC) → a Python thread per LOIC thread opens one connection and repeats send("U dun goofed"), sleep Delay+1 ms, reconnecting when the server closes. Departure: an emulator, not the WinForms binary; speed slider 5 instead of 0 so 1.5 s of flood stays under 1 MB
- Traces: attack.pcap — 10 emulated LOIC threads, about 1500 small segments per second for 1.5 s; rule 277: 200 small client segments in one second on one connection pair with almost no reply data, fires; rule 278: default message "U dun goofed" in the payload, fires
- Traces: benign.pcap — 6 page loads of 31 requests over keep-alive connections, then one 300 KB upload in full-size segments; rules 277 and 278 stay silent
- Generator: lab — rule 277 counts segments per second, so it needs a real TCP stack (segmenting, Nagle off, ACK pacing) and a real server that closes the connection
- Server/client: nginx:1.27-alpine victim; python:3.12-slim generator running loic_emu.py (stdlib)
- Destination: ~/experiments/attack-us26-rulegen/mmt/labs/277.loic_tcp_flood (named by the requester); pcaps copied to lab/mmt/pcap/ of the example bundle
- Out of scope: LOIC UDP and ICMP modes; a changed message (rule 277 covers it, rule 278 does not)

## Log
- 2026-12-02: issue #91 T1498.001 TCP flood rules 277/278 need LOIC TCP traces → attack.pcap, benign.pcap
