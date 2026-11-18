# Mission: Produce an attack/benign pair of cleartext HTTP requests for the Snort 3 community rule sid 42886 (HttpBrowser User-Agent): requests whose User-Agent header contains "HttpBrowser/1.0" in any case in the attack trace; ordinary requests and requests carrying "HttpBrowser/1.0" outside the User-Agent header (another header, the URI, the body) or a near-miss User-Agent in the benign trace
- Scope: HTTP requests carrying the HttpBrowser RAT User-Agent against a static nginx, for converting Snort sid 42886 to mmt-security rule 230
- Consumer: snort-to-mmt-rule: verify_conversion.sh replays both traces in Snort 3 (original rule) and mmt-security (converted rule 230); probe_attrs.sh on http.user_agent
- Protocol: HTTP/1.1 over TCP 80 (cleartext)
- Traces: attack.pcap — 4 requests with User-Agent "HttpBrowser/1.0", "httpbrowser/1.0", "Mozilla/4.0 (compatible; HTTPBROWSER/1.0)" (GET) and "HttpBrowser/1.0" (POST: the rule has no method condition), each answered by the server
- Traces: benign.pcap — the same server: GETs with browser and curl User-Agents, "HttpBrowser/1.0" in an X-Client header, in the URI path and in a POST body (each with a normal User-Agent), and GETs with near-miss User-Agents "HttpBrowser/1.1" and "HttpBrowser 1.0", each answered; no request whose User-Agent contains "httpbrowser/1.0" in any case
- Generator: lab — the consumer replays the traces in two real engines (Snort 3 with stream reassembly and http_inspect, MMT-DPI per packet); a real HTTP client/server pair gives real framing and handshakes
- Server/client: nginx:1.27-alpine (answers 200 to everything), python:3.12-slim stdlib http.client (template http-payloads)
- Destination: check/lab/230.mal_httpbrowser_ua/ in the mmt-security work clone; traces copied to the experiment bundle lab/
- Out of scope: the HttpBrowser malware itself, any C2 protocol beyond the User-Agent, TLS, other community rules

## Log
- 2026-11-18: snort-to-mmt-rule needs attack + benign traces for sid 42886 → attack.pcap, benign.pcap
