# Research: CVE-2021-44228

## Intel (fetch_intel.py, cve.org)
## CVE-2021-44228
Source: https://www.cve.org/CVERecord?id=CVE-2021-44228

**Description:** Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases 2.12.2, 2.12.3, and 2.3.1) JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints. An attacker who can control log messages or log message parameters can execute arbitrary code loaded from LDAP servers when message lookup substitution is enabled. From log4j 2.15.0, this behavior has been disabled by default. From version 2.16.0 (along with 2.12.2, 2.12.3, and 2.3.1), this functionality has been completely removed. Note that this vulnerability is specific to log4j-core and does not affect log4net, log4cxx, or other Apache Logging Services projects.

**Weakness:** CWE-20 Improper Input Validation; CWE-400 Uncontrolled Resource Consumption; CWE-502 Deserialization of Untrusted Data
**Affected:** Apache Software Foundation Apache Log4j2

**References likely to hold a PoC, lab or pcap:**
- http://packetstormsecurity.com/files/165225/Apache-Log4j2-2.14.1-Remote-Code-Execution.html
- http://packetstormsecurity.com/files/165260/VMware-Security-Advisory-2021-0028.html
- http://packetstormsecurity.com/files/165270/Apache-Log4j2-2.14.1-Remote-Code-Execution.html

Additional source read: https://github.com/nhnghia/log4shell-pcaps (fork of fox-it/log4shell-pcaps; README evasion table EV0-EV8) and its pcaps.

## Indicators (network-observable)
| # | Indicator | Source |
|---|---|---|
| 1 | HTTP request where a header value or the URI (raw or %-encoded) contains a log4j lookup `${` that resolves to `jndi:` + scheme (`ldap`, `ldaps`, `rmi`, `dns`, `iiop`, `http`) `://` | cve.org record: "attacker who can control log messages ... LDAP and other JNDI endpoints"; README of nhnghia/log4shell-pcaps |
| 2 | Carrier fields seen in the wild: URI query (`/test?q=...`, URL-encoded by clients), `User-Agent`, `X-Api-Version`, `Authorization: Basic <base64 of "user:${jndi...}">` | pcaps `ldap-uri-params-*`, `ldap-user-agent-*`, `rmi-x-api-version-*`, `ldap-basic-auth-*` |
| 3 | Obfuscations: `${::-j}`, `${lower:x}`, `${upper:x}`, `${env:NAME:-}`, nested `${${lower:jndi}...}`, runs of `:` / spaces in `${:::-j}` | README table EV1..EV8 |
| 4 | Direction client -> server, any TCP port (8000, 8888 in the pcaps) | pcaps |
| 5 | Post-exploit (not the scope): outbound LDAP/RMI connection from victim to attacker host, `.class` retrieval over HTTP (`Java/1.8.0_181` UA) | pcaps (`/Exploit*.class`) |

Variants: V1 URI (encoded), V2 User-Agent, V3 other header (X-Api-Version), V4 Basic-auth base64 (needs base64 decode: out of scope unless feasible), V5 HTTP method / body (not in scope), V6 HTTPS/TLS-encrypted (not detectable on the wire).
Not detectable on the wire: encrypted payloads (TLS/ldaps on 443 inside TLS), host-side log content.

## Existing rules
| Rule | Source | Detects | Match basis |
|---|---|---|---|
| rules/77.log4shell_attack.xml (property_id 77; description cites CVE-2021-44832, but payloads are the CVE-2021-44228 ones) | mmt-security repo, check/expect/77.log4shel_ldap_uri_params_ev0_1request.csv | `em_check_log4shell(http.uri)` or `(http.user_agent)`: URL-decode, lower-case, strip blanks, then `strstr` against 16 fixed obfuscated strings from nhnghia/log4shell-pcaps (all start `${${` or `${j${`; the plain `${jndi:ldap://` is NOT in the list) | same indicator (CVE family, http.uri/http.user_agent, jndi strings) |
| other rules/*.xml using http.uri/http.user_agent | grep | rules 15 nikto, 19 SQLi, 34-36 user agents etc. | related, not compared |
| Snort/Suricata/ET: ET Open sids for Log4j (e.g. 2034647 "ET EXPLOIT Apache log4j RCE Attempt (http ldap) (CVE-2021-44228)") and FOX-SRT sids 21003733/21003735 cited in the pcap README | indicators only, text not copied | URI/header JNDI string | cited by sid, not runnable here |

## External traces
(sha256 in /out/work/ext/SHA256SUMS; origin https://github.com/nhnghia/log4shell-pcaps/raw/main/log4shell-{ldap,rmi}-pcaps/<name>)
- 72 pcaps downloaded: ldap-/rmi- x {uri-params, user-agent, basic-auth, x-api-version(rmi only), http-method(ldap only)} x ev0..ev8, 1.5 MB total. Roles: attack for uri-params / user-agent / x-api-version (JNDI string in cleartext header/URI); basic-auth is attack but base64 (needs decoding); http-method pcaps hold the payload in the method token, which MMT may not dissect as HTTP (verify).
- Repo: check/pcap/77.log4shel_ldap_uri_params_ev0_1request.pcap sha256 a8e400806a3316d2c825a1545a33541390b090a5e0d90a10d6ecf83ab8f66088 (attack, V1, 5206 B; same as ldap-uri-params-ev0 trimmed).
- Benign HTTP (repo): check/pcap/http_1flow_p30.pcap sha256 3d4b8ca89a3f13b56d7e442a6e8e0b58a9319a39821a4557551f3e3b52cb0b15; check/pcap/http_mal.pcap sha256 1eb7ee5770200703f8c33922f1c5a1b6cbd9c9b677fea2202970b757999e7312 (malformed HTTP, not an attack).

## Evidence plan
- cyberlab: UNAVAILABLE (Docker daemon not reachable; `cyberlab doctor` failed). No lab built by hand.
- Per-variant evidence: external nhnghia traces (V1 uri-params, V2 user-agent, V3 x-api-version, ldap+rmi, EV0-EV8) cover all in-scope variants. A crafted pcap (labelled `crafted`) for plain `${jndi:ldap://` and benign `${...}` look-alikes (neither covered externally). Window/rate not relevant.
- Benign: http_1flow_p30.pcap + crafted benign HTTP with `${user}` template, the word jndi without lookup.
- Status cap: PARTIAL (lab unavailable, crafted traces).
