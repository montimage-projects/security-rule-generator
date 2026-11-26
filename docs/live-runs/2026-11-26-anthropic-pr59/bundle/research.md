# Research — CVE-2021-44228 (Log4Shell)

## Intel (fetch_intel.py CVE-2021-44228, saved in $WORK/intel.txt; source https://www.cve.org/CVERecord?id=CVE-2021-44228)
Log4j2 2.0-beta9..2.15.0: message lookup substitution allows attacker-controlled JNDI (LDAP and other) endpoints -> RCE from any logged string. 2.15.0 disabled by default, 2.16.0 removed.

## Indicators (network-observable)
| # | Indicator | Source |
|---|---|---|
| 1 | HTTP request (client->server) with a `${jndi:<proto>://host:port/path}` lookup in any logged field: URI/query, User-Agent, other headers (X-Api-Version, Referer, Cookie, Authorization) | https://www.cve.org/CVERecord?id=CVE-2021-44228 (description: "attacker who can control log messages or parameters"); https://github.com/nhnghia/log4shell-pcaps README (URI params, user-agent, basic-auth, x-api-version pcaps) |
| 2 | Schemes after `jndi:`: ldap, ldaps, rmi, dns, iiop, nis, corba, http | CVE description ("LDAP and other JNDI related endpoints"); https://logging.apache.org/log4j/2.x/security.html |
| 3 | Obfuscation (evasions EV1-EV8 of nhnghia/log4shell-pcaps README): `${::-j}`, `${lower:..}`, `${upper:..}`, `${env:X:-}`, many colons `${:::::-j}`. All still begin with `${` and contain `://` after the lookup; each letter of "jndi" appears in order among the nested lookups | https://github.com/nhnghia/log4shell-pcaps (README table "EV") |
| 4 | URL-percent-encoding of the lookup in the URI query (clients encode `${`) | pcap ldap-uri-params-ev*.pcap (URI shows %24%7B...) |
| 5 | Base64 in `Authorization: Basic` (EV7 pcap) — payload not visible in plain text | ldap-basic-auth-ev7.pcap |
| 6 | Stage 2: victim fetches /Exploit*.class over HTTP (User-Agent Java/1.8.0_181) and LDAP/RMI callback; not part of this rule (different stage, different flow) | ldap-*-ev*.pcap |

Not detectable on the wire: payloads inside TLS, in non-HTTP protocols (not in scope), base64 in Basic auth without decoding (limit; could be decoded, see design).

## Existing rules
- rules/77.log4shell_attack.xml (property_id 77, ATTACK): `em_check_log4shell(http.uri)` / `(http.user_agent)`; match basis: CVE keyword (cites CVE-2021-44832 in its description) + same indicator (JNDI in URI/UA). Checks a fixed list of 16 exact lowercase-normalized signatures after url-decoding; does NOT list plain `${jndi:ldap://` and covers only http.uri and http.user_agent. Source comment: nhnghia/log4shell-pcaps. Compared by running in Step 6.
- rules/222.detect_patient_data_injection.xml: keyword 'jndi/log4' hit; related, not compared (to be confirmed in re-check).
- 33.trojan.http.uri, 15.nikto, 34.DoS_UserAgentStr: share http.uri/http.user_agent only: related, not compared.
- Rules in other engines: ET Open has sids for Log4Shell (e.g. 2034647 "ET EXPLOIT Apache log4j RCE Attempt (http ldap) (CVE-2021-44228)") — indicators only, cited by public index https://rules.emergingthreats.net/open/ ; text not copied. (Not fetched in this run.)

## External traces
All from https://github.com/nhnghia/log4shell-pcaps (raw.githubusercontent.com/nhnghia/log4shell-pcaps/main/<dir>/<file>), downloaded to $WORK/ext/. License: see repo LICENSE. Each pcap = one malicious HTTP request + vulnerable app's callback flow (LDAP/RMI/HTTP class fetch).
| file | sha256 | role / variant | size |
|---|---|---|---|
| check/pcap/77.log4shel_ldap_uri_params_ev0_1request.pcap (repo) | a8e40080...f66088 | attack, URI EV1 (url-encoded) | in repo |
| ldap-uri-params-ev0.pcap | f328c22f25fa74f59628a2cc5abfaa180d677cdccb5bc3d309c53526fa65d9c0 | attack, URI, ev0 label (payload is ::-j form) | 56278 |
| ldap-uri-params-ev2.pcap | 9c73998313930a624058f662c243bb7937945f752d5c9faeabcf0e44a6374c63 | attack, URI, `${lower:jndi}` | 20060 |
| ldap-uri-params-ev6.pcap | 6c2d6326c55f1894ce6d9d003312ce3708d481c1dac9f24fcf3603887237d58e | attack, URI, `${env:DOESNOTEXIST:-}` | 13927 |
| ldap-user-agent-ev0.pcap | fc7c1046236129b797e0083bad5f98865e265b5c33daf1c3ce1ac1712ee7b8e3 | attack, UA | 56231 |
| ldap-user-agent-ev5.pcap | d6b04d1e2e9d7e51ec9f1f6a2b561eac22a4aebab08c0c238fabb677795c68e6 | attack, UA, upper/lower mix | 44305 |
| ldap-basic-auth-ev7.pcap | 8eedebe9bc86004c05a30e126e1a737cbd77846c7ecbc0f01dbb448cfcdd6496 | attack, Authorization Basic (base64) | 17293 |
| rmi-uri-params-ev0.pcap | 3614dcfad4cdbc93d1b459c5f6c792443d5f860835dd145ca580fe3d9398a9cf | attack, URI, rmi scheme | 7153 |
| rmi-x-api-version-ev0.pcap | 9e877e9f6d4411d53c590b9cc7fc796ecf27b9eee1afa6236dfdd5573b4f95b2 | attack, X-Api-Version header (not a dissected attribute) | 7079 |
| ldap-http-method-ev0.pcap | 655a3e01268bdd7fb1b607c0d156777b02fc1f358cd454d2b7dbd6cae759c284 | stage 2 only (Exploit*.class fetch, no JNDI string) — negative control / benign-ish HTTP | 56265 |
Benign: check/pcap/http_1flow_p30.pcap, check/pcap/http_mal.pcap (repo HTTP), plus cyberlab benign.pcap.

## Evidence plan
cyberlab mission (Vulhub log4j / vulnerable app), variants: V1 plain `${jndi:ldap://` in URI; V2 obfuscated in User-Agent; V3 other header (X-Api-Version). Each with attack.pcap + benign.pcap. External traces above are tested in addition.
