# Mission: Produce LOIC TCP-flood traces (default and custom message) and a benign HTTP trace against one nginx web server
- Scope: LOIC TCP mode (XXPFlooder, protocol TCP) against an nginx web server on TCP 80, for Snort 3 rules sid 1091052 and 1091053 (issue #91, T1498.001)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1091052 and 1091053, snort.sh probe http_inspect stream_tcp
- Protocol: TCP 80 (LOIC payload is not HTTP; the server port is the LOIC default 80)
- Standards: T1498.001 Network Denial of Service: Direct Network Flood (attack.mitre.org/techniques/T1498/001/, fetched 2026-12-02); CAPEC-482 TCP Flood (fetched 2026-12-02); no CVE (a flood exploits no vulnerability)
- Method: LOIC source NewEraCracker/LOIC src/XXPFlooder.cs (TCP branch) and src/frmMain.Designer.cs (default message "U dun goofed", port 80, 10 threads) → a stdlib Python re-implementation: 10 threads, each connects (NoDelay) and sends Data (+6 random A-Z when "append random chars" is set) in a loop with a Delay+1 ms pause; on a send error the thread reconnects. LOIC itself (a .NET WinForms GUI) is not run.
- Traces: attack.pcap — 10 connections x 150 sends of the default message "U dun goofed", >200 data segments in 1 s from one source; rule 1091052 (default message on >3 connections in 5 s by_src) fires; rule 1091053 (first data of >5 connections to a web port is not HTTP, 10 s by_src) fires
- Traces: attack-custom.pcap — the same flood with a custom message "Anonymous was here" plus 6 random letters; rule 1091052 stays silent (message changed); rule 1091053 fires
- Traces: benign.pcap — browser-like keep-alive page loads, API calls, and POST requests whose small JSON body is sent in its own segment (python-requests style), at human pace; rules 1091052 and 1091053 stay silent
- Generator: lab — the rules key on a rate (detection_filter) and on segment sizes, so real TCP segmentation and timing are needed
- Server/client: victim nginx:1.27-alpine; generator python:3.12-slim running loic_tcp.py (stdlib)
- Destination: labs/1091052.loic_tcp_flood in the scratch rules repo (named by the caller); traces copied to examples/2026-12-02-attack-us26/lab/snort/
- Out of scope: LOIC UDP mode, LOIC HTTP mode (mission 1091050.loic_http_flood), SYN floods

## Log
- 2026-12-02: Step 6 correction: the rules were redesigned after replay showed that Snort 3 reassembles port-80 streams (http_inspect), so per-segment size/rate is not visible to rules; the Traces lines now give the final rule conditions. The traces themselves are unchanged and still show >200 short segments per second.
- 2026-12-02: benign expectation filter corrected (tshark puts http.request on the frame that completes reassembly, i.e. the body segment, so "!http.request" hid the body segments); no regeneration.
- 2026-12-02: snort-rule-generator issue #91 T1498.001 TCP variant → attack.pcap, attack-custom.pcap, benign.pcap
