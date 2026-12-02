# Mission: Produce LOIC HTTP-flood traces (both LOIC header generations) and a benign browser-like trace against one nginx web server
- Scope: LOIC HTTP flood (HTTPFlooder) against an nginx web server on TCP 80, for Snort 3 rules sid 1091050 and 1091051 (issue #91, T1498.001)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1091050 and 1091051, snort.sh probe http_inspect stream_tcp
- Protocol: HTTP/1.1 over TCP 80 (cleartext)
- Standards: T1498.001 Network Denial of Service: Direct Network Flood (attack.mitre.org/techniques/T1498/001/, fetched 2026-12-02); no CVE (a flood exploits no vulnerability); CAPEC-488 HTTP Flood (capec.mitre.org/data/definitions/488.html, fetched 2026-12-02 with fetch_intel.py; see rulegen/snort.md)
- Method: LOIC source NewEraCracker/LOIC src/HTTPFlooder.cs + src/Functions.cs RandomHttpHeader (v2.9.9.9, 2016) and HTTPFlooder.cs at e1bca74cae (older generation, MSIE 6.0 UA) → a stdlib Python re-implementation of the flood loop: 10 threads, one GET per new TCP connection (NoDelay), read up to 128 bytes of the reply, close, sleep Delay+1 ms. LOIC itself (a .NET WinForms GUI) is not run.
- Traces: attack.pcap — 300 LOIC 2016-generation requests ("GET / HTTP/1.1", Host, random Firefox 36-46 User-Agent, Accept: */*, nothing else), one per connection, >50 SYN to port 80 in 1 s from one source; rule 1091050 (LOIC header block, >20 in 1 s by_src) fires; rule 1091051 (>50 SYN to an HTTP port in 1 s by_src) fires
- Traces: attack-v2010.pcap — 300 LOIC older-generation requests (Host, User-Agent "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.0)", nothing else), one per connection; rule 1091050 fires; rule 1091051 fires
- Traces: benign.pcap — 3 browser page loads (Firefox-like headers incl. Accept-Language/Accept-Encoding/Connection keep-alive, 6 objects each on 2 keep-alive connections), 5 curl-like and 5 python-requests-like API calls, at human pace; rules 1091050 and 1091051 stay silent
- Generator: lab — the rules key on a rate (detection_filter), so real TCP handshakes and real timing are needed
- Server/client: victim nginx:1.27-alpine (small static reply); generator python:3.12-slim running loic_http.py (stdlib)
- Destination: labs/1091050.loic_http_flood in the scratch rules repo (named by the caller); traces copied to examples/2026-12-02-attack-us26/lab/snort/
- Out of scope: LOIC TCP/UDP mode (own mission 1091052.loic_tcp_flood), slowloris/ReCoil modes, HTTPS

## Log
- 2026-12-02: benign expectation corrected: the brief wrongly excluded every Host/User-Agent/Accept-only request; curl sends that shape legitimately, so the check now keys on the browser User-Agent (no regeneration).
- 2026-12-02: snort-rule-generator issue #91 T1498.001 HTTP variant → attack.pcap, attack-v2010.pcap, benign.pcap
