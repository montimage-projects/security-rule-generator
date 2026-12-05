# Mission: lab captures of HTTP(S) DoS tools against an nginx victim (slow and application-exhaustion floods)
- Scope: HTTP-layer DoS for ATT&CK T1499.002 (slow/partial requests) and T1499.003 (application exhaustion floods), plus benign browsing; for snort-rule-generator
- Consumer: snort-rule-generator (test_rule.sh) for issue #91 batch 2 group G1
- Protocol: HTTP over cleartext TCP/80
- Standards: T1499.002 Endpoint DoS: Service Exhaustion Flood; T1499.003 Endpoint DoS: Application Exhaustion Flood (ATT&CK Enterprise, confirmed by fetch_intel.py)
- Method: real slowhttptest (-H slow headers) and slowloris.pl; real GoldenEye (py3); a source-faithful py3 port of HULK (the original is python2). Bounded by timeout so each run ends.
- Tool modes: slowhttptest=-H; slowloris.pl=partial headers; GoldenEye=get flood; HULK=get flood
- Traces: slowhttptest.pcap; slowloris.pcap; goldeneye.pcap; hulk.pcap; benign.pcap
- Generator: lab — real tools for real segmentation, incomplete requests and header bytes
- Server/client: victim nginx:1.27-alpine; generator Debian 12 (slowhttptest, perl/slowloris.pl, python3/GoldenEye, HULK py3 port)
- Destination: this lab directory
- Out of scope: TLS payloads, any non-lab host

## Log
- 2026-12-05: initial G1 HTTP DoS captures for issue #91 batch 2
