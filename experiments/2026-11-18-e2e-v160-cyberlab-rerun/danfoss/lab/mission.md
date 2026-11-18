# Mission: Produce an attack/benign pair of cleartext HTTP requests to a Danfoss AK-SM/AK-SC StoreView XML interface stub: unauthenticated XML-API command POSTs to /html/xml.cgi and /xml.cgi (ports 80 and 8080) in the attack trace, ordinary HTTP and look-alike XML POSTs to other paths in the benign trace
- Scope: HTTP requests to the Danfoss AK-SM/AK-SC XML interface endpoint (xml.cgi) against a stub web server, for mmt-security rule 230
- Consumer: mmt-rule-generator: test_rule.sh --attack/--benign for rule 230, probe_attrs.sh on http.method http.uri
- Protocol: HTTP/1.1 over TCP 80 and 8080 (cleartext)
- Traces: attack.pcap — POST requests whose path is /html/xml.cgi or /xml.cgi with a `<cmd action="...">` body and no credentials (documented-shape variants: /html/xml.cgi text/xml on 80, /xml.cgi text/plain on 80, /html/xml.cgi on 8080; absolute-form target http://victim/xml.cgi; speculative variants: upper-case path, query string, percent-encoded dot), each answered by the server
- Traces: benign.pcap — the same server on 80 and 8080: GET pages, a POST with the same `<cmd>` body to a different .cgi path, POSTs to paths that only contain xml.cgi as a prefix/suffix (xml.cgi.bak, notxml.cgi), each answered; no request path ending in /xml.cgi
- Generator: lab — a real HTTP stack (nginx + Python http.client) gives real request framing (headers and body may land in separate segments); no Danfoss firmware image exists, so the victim is a stub that answers 200 and executes nothing
- Server/client: nginx:1.27-alpine (stub answering 200 on 80 and 8080), python:3.12-slim stdlib http.client
- Destination: check/lab/230.danfoss_xml_api/ in the mmt-security checkout; traces copied to check/pcap/230.danfoss_xml_api.pcap (+ _benign)
- Out of scope: the authentication-bypass mechanism itself (unverified, not reproduced); setpoint/defrost write commands; TLS on 443/3443; real Danfoss firmware

## Log
- 2026-11-18: rule 230 needs attack + benign traces → attack.pcap, benign.pcap
- 2026-11-18: add the documented absolute-form request target (POST http://victim/xml.cgi) to the attack mode → attack.pcap regenerated
