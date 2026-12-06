# Mission: Produce HTTP C2 traffic reproducing MITRE Caldera's Sandcat agent beacon and a domain-account-discovery tasking (ATT&CK T1087.002 over HTTP), plus a benign HTTP-browse negative, so the batch-3 G1 detection rules can be tested on realistic packets. Reimplementation (Caldera server is Windows/Python app + the ability targets Windows net.exe); only the documented wire contract is reproduced.
- Scope: Caldera Sandcat HTTP contact markers (POST /beacon, default sandcat User-Agent, base64(JSON) agent profile) carrying a net-user-domain account-discovery tasking and its (inert) result, for security-rule-generator #91 batch-3 group G1 technique T1087.002 Account Discovery: Domain Account.
- Consumer: calling agent (issue #91 batch-3 rule writers, Snort 3 / Suricata 7 / MMT-Security).
- Protocol: HTTP/1.1 cleartext over TCP 8888 (Caldera default server port). No TLS so the /beacon URI, User-Agent and base64 profile body are visible.
- Standards: T1087.002 Account Discovery: Domain Account (Discovery). CVE none. CWE/CAPEC not checked (calling-agent request derives from the dataset ATT&CK id).
- Method: a clean-room reimplementation of the Caldera HTTP contract. The agent POSTs base64(JSON profile) to {server}/beacon with Caldera's default Sandcat User-Agent; the server replies base64(JSON) with one base64-encoded command (net user /domain); the agent returns an inert canned domain-account listing as base64(JSON) results on the next /beacon. Reproduced markers and upstream source: URI /beacon and base64(StdEncoding) body from mitre/sandcat gocat/contact/api.go @ 1a688193ede137bb62d99084823fefd06d7f3e7d; default group "red", c2 "HTTP" and the User-Agent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/60.0.3112.113 Safari/537.36" from gocat/sandcat.go. Departures: no real Caldera server/agent and no real net.exe (inert canned output); synthetic PAW/host; no exploit code.
- Tool version: reimplementation pinned to the mitre/sandcat HTTP contact at commit 1a68819 (master, within the 2024..2026 window); Python 3.11 stdlib (Debian 12-slim @sha256:734a72b3).
- Era: 2024..2026
- Traces:
  - caldera-beacon.pcap — T1087.002: the Sandcat agent beacons to POST /beacon (default Chrome/60.0.3112.113 User-Agent, base64(JSON) profile), is tasked net user /domain, and returns an inert canned domain-account list. [attack]
  - http-browse.pcap — benign HTTP browsing of the same intranet server: normal GET / and /index.html with a Firefox User-Agent; no /beacon, no base64 profile. [benign]
- Generator: lab (reimplementation: a Caldera-stub C2 server + a Sandcat-stub agent reproduce the real HTTP contract; timing and framing are real, the C2 logic is a minimal stand-in).
- Server/client: victim built from server-image (Debian 12-slim @sha256:734a72b3, Python stdlib Caldera-stub C2 on :8888); generator built from agent-image (Debian 12-slim @sha256:734a72b3, Python stdlib Sandcat-stub agent + curl).
- Stand-ins: 203.0.113.102 = the Caldera-stub C2 server; 203.0.113.112 = the Sandcat agent host. RFC 5737 TEST-NET addresses, not IoCs.
- Destination: ~/experiments/attack-us26-b3/labs/G1/caldera-http; traces copied to ~/experiments/attack-us26-b3/traces/caldera-http/ and to the Mac example lab/shared/G1.
- Out of scope: the real Caldera framework; working command execution; file upload/download abilities.

## Log
- 2026-12-06: batch-3 G1 — created caldera-http lab (reimplementation of the Caldera Sandcat HTTP /beacon contract); modes caldera-beacon, http-browse.
