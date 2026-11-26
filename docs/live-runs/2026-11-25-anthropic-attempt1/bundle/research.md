# Research — CVE-2021-44228 (Log4Shell)

## fetch_intel.py output (https://www.cve.org/CVERecord?id=CVE-2021-44228)
Apache Log4j2 2.0-beta9..2.15.0: JNDI lookups in log messages/parameters allow attacker-controlled LDAP (and other JNDI) endpoints -> RCE. CWE-20/400/502. Full output: `$WORK/intel.txt`.

## Indicators (network-observable)
| # | Indicator | Source |
|---|---|---|
| 1 | HTTP request (cleartext) whose URI / query string, User-Agent, any other header (X-Api-Version, Authorization: Basic <base64>, Referer, Cookie...) or body carries a `${jndi:<scheme>://host:port/path}` lookup; schemes ldap, ldaps, rmi, dns (also iiop, corba, nis, nds, http) | https://logging.apache.org/log4j/2.x/security.html ; https://github.com/nhnghia/log4shell-pcaps (README + pcaps) |
| 2 | Obfuscation variants that Log4j resolves itself: `${${::-j}${::-n}...}`, `${${lower:j}ndi:...}`, `${${upper:n}}`, `${j${env:X:-}ndi:...}`, `${${:::::-j}ndi:`, `${${:  :  :-j}ndi:` | nhnghia/log4shell-pcaps ev0..ev8; Packet Storm 165307 "Log4j RCE Word Bypassing" |
| 3 | URL-percent-encoding of the payload in the URI | pcap ldap-uri-params-ev0 |
| 4 | Base64 payload inside `Authorization: Basic` | pcap ldap-basic-auth-ev7, rmi-basic-auth-ev0 |
| 5 | Callback fetches (`GET /Exploit<rand>.class`, User-Agent Java/1.8.0_181) are the *second stage*; not part of this rule |  pcaps |

Not detectable on the wire: TLS-wrapped requests; DNS-based exfil of `${env:...}` values (different protocol); host-side log4j config. Unverified/not covered: `${base64:..}`, `${date:..}`, `${ctx:..}` obfuscations.

## Variants
V1 plain `${jndi:ldap://` in User-Agent / URI; V2 nested lookup obfuscation; V3 URL-encoded in URI; V4 other header (X-Api-Version, rmi); V5 base64 inside Authorization Basic.

## Existing rules
- `rules/77.log4shell_attack.xml` (property_id 77, ATTACK, source nhnghia/log4shell-pcaps): checks `http.uri` and `http.user_agent` against a list of 16 fixed obfuscation signatures after URL-decoding, lower-casing and removing blanks. Match basis: same indicator (JNDI lookup in uri/UA). Covers V1, V3, a subset of V2 (only listed signatures); no other header, no body, no base64. Its description cites CVE-2021-44832 (a different CVE) — noticed, not touched.
- `grep -l 'http.user_agent' rules/*.xml`: 34.DoS_UserAgentStr (related, not compared: user-agent blacklist), 15.nikto (related, not compared).
- Snort/Suricata/ET Open: not searched (no ruleset supplied and none consulted) — indicator-only comparison impossible.

## External traces
Source: https://github.com/nhnghia/log4shell-pcaps (LICENSE in repo), downloaded to `$WORK/ext/`; SHA-256 in `$WORK/ext.sha256`. All carry cleartext HTTP on ports 8000/8888 (attack) + 80/8080 callback (`/Exploit*.class`).
| file | role | variant | sha256 (12) |
|---|---|---|---|
| check/pcap/77.log4shel_ldap_uri_params_ev0_1request.pcap (repo) | attack | V3 uri encoded | a8e400806a33 |
| ldap-uri-params-ev0.pcap | attack | V3 | f328c22f25fa |
| ldap-user-agent-ev0.pcap | attack | V2 (::-j) in UA | fc7c10462361 |
| ldap-user-agent-ev7.pcap | attack | V2 (`${:  :  :-j}ndi`) in UA | 10f687b29506 |
| rmi-x-api-version-ev0.pcap | attack | V4 X-Api-Version, rmi | 9e877e9f6d4e |
| rmi-x-api-version-ev3.pcap | attack | V4 (lower:lower:jndi) | 17814d83a345 |
| ldap-basic-auth-ev7.pcap | attack | V5 Authorization Basic base64 | 8eedebe9bc86 |
| rmi-basic-auth-ev0.pcap | attack | V5 | 9b7ae46a8247 |
| rmi-uri-params-ev8.pcap | attack | V2+V3 (`::::::::::::::-j`, rmi) | bca762d016dd |
| ldap-http-method-ev0.pcap / ev7.pcap | attack | V6: payload placed in the HTTP *method* position (`${...} /test HTTP/1.1`, malformed request, checked with scapy; MMT likely will not classify it as http) | 655a3e01268b / 6400a67004c6 |
| check/pcap/http_1flow_p30.pcap (repo) | benign HTTP | — | 3d4b8ca89a3f |
Other pcaps exist in the repo (ev1..ev8 of each kind, ldaps pcapng); only a representative subset was fetched.

## Evidence plan
Cyberlab: **unavailable** (Docker daemon not reachable; `cyberlab doctor` failed). Without cyberlab, external traces above are the evidence for V1-V5; a crafted pcap (labelled `crafted`) supplies benign HTTP traffic that mentions JNDI-lookalike text plus the variants no external trace covers (e.g. dns scheme, header Referer). Rule is single-packet/no-window, so timing is not a concern; framing: attack in one segment.
