# Research — 2026 European cold-chain refrigeration attack

## Incident context

- CERT-FR alert `CERTFR-2026-ALE-012` (12 Oct 2026, updated 16 Oct 2026): "many
  compromises" of Danfoss AK-SM / AK-SC and Copeland/Dixell XWEB remote
  refrigeration controllers; recommends removing internet exposure, checking
  defrost ranges, and Danfoss Strict security mode / default-password changes.
  https://cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-012/
- Reuters, 2 Nov 2026: attack spread from France (11 Oct) to Belgium,
  Luxembourg, Sweden, Estonia, Ireland and others; units switched to defrost
  mode, temperatures up to 50 C.
  https://www.reuters.com/business/retail-consumer/temperature-soars-swedish-grocery-store-freezers-one-store-blames-hackers-2026-11-02/
- The Guardian, 2 Nov 2026: up to 700 French supermarkets in the first wave;
  evaporators switched to defrost; Estonia's Selver chain reported a computer
  controlling refrigeration was accessed and set to 50 C.
  https://www.theguardian.com/world/2026/nov/02/supermarket-freezers-across-europe-hit-by-second-suspected-cyber-attack
- ANSSI (via Silicon UK, 22 Oct 2026): initial access was "basic security
  flaws", direct internet exposure and weak passwords; not necessarily an
  outdated-firmware exploit.
  https://www.silicon.co.uk/cybersecurity/france-supermarket-hack-631974

## CVE-2025-41450 (the documented bypass primitive)

`fetch_intel.py CVE-2025-41450`:

```
## CVE-2025-41450
Source: https://www.cve.org/CVERecord?id=CVE-2025-41450
Description: Improper Authentication vulnerability in Danfoss AKSM8xxA Series.
This issue affects Danfoss AK-SM 8xxA Series prior to version 4.2
Weakness: CWE-305: Authentication Bypass by Primary Weakness
Affected: Danfoss AK-SM 8xxA Series
Scores: cvssV3_1 8.2 CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:L/A:H
Other references:
- https://www.danfoss.com/en/service-and-support/coordinated-vulnerability-disclosure/danfoss-security-advisories/dsa-2025-03-01/
```

- Claroty Team82 (9 Aug 2026): the hidden "code-of-the-day" path is reached by
  `xml.cgi` requests with `action="getauth"` plus a service-mode attribute;
  success grants full admin (`authtype=16777215`).
  https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers
- Synacktiv advisory (2023, AK-SM 800 / AK-SC 255 / AK-SC 355): `xml_load_file`
  sets `eds_only` / `quantum_only` from request attributes and calls
  `check_authorize` -> `check_code_of_day(password)`. The same family was
  involved in the 2026 incident.
  https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf
- Ironhackers (14 Oct 2026): reproduction against a rehosted AK-SM 800A:
  `POST /xml.cgi` with
  `<cmd user="" password="87796" lang="English" version="C" action="getauth" eds_only="1"></cmd>`
  returns `<authtype>16777215</authtype><accesslevel>1</accesslevel>`.
  https://ironhackers.es/en/danfoss-ak-sm-800a-cve-2025-41450/
- Midnight Blue (Nov 2026): confirms `POST /xml.cgi`, `Server: Danfoss SM800A`,
  and that `getauth` is the only command allowed through the pre-auth WAF.
  https://www.midnightblue.nl/blog/multiple-rce-danfoss-aksm800a

## Network-observable indicators

| # | Indicator | Protocol / field | Source |
|---|-----------|------------------|--------|
| 1 | HTTP request to the StoreView XML endpoint `/xml.cgi` | `http.method`, `http.uri` | Ironhackers PoC; Midnight Blue |
| 2 | XML body contains the `getauth` action | `http.p_payload` | Claroty; Ironhackers |
| 3 | Body contains hidden service-path attribute `eds_only` | `http.p_payload` | Synacktiv advisory; Ironhackers |
| 4 | Alternate hidden attribute `quantum_only` (same code path) | `http.p_payload` | Synacktiv advisory |
| 5 | `user=""` and a 5-digit numeric `password` (date-derived code) | `http.p_payload` | Ironhackers |
| 6 | On success: response body `authtype=16777215`, `accesslevel=1` | HTTP response body | Ironhackers |
| 7 | Server banner `Danfoss SM800A` / StoreView title (context, not attack) | `http.server` / response | Midnight Blue; Claroty |

Indicators 1-4 are the rule's primary signature. Indicator 5 is characteristic
but not required: a legitimate service login also uses a 5-digit code, while
`eds_only` / `quantum_only` should not appear in normal StoreView Web login.
Indicator 6 is a success signal but is not needed to detect the attempt.

## Attack variants (payload forms)

1. `eds_only="1"` (AK-SM 800 / AK-SC / older AK-SM 800A path).
2. `quantum_only="1"` (alternate service path in the same handler).
3. Attribute order, single vs double quotes, and whitespace around `=` may vary
   because the endpoint parses XML attributes, not a fixed byte string. The
   matcher therefore looks for the attribute names, not exact quoting.

All three payload forms have an attack pcap in `$WORK/lab/`; the first is also
registered in `check/pcap/230.danfoss_storeview_auth_bypass.pcap`.

## Transport and repetition notes

- Cleartext HTTP on management ports (80/8080 in the PoCs) is visible to the
  rule. HTTPS on 443/3443 is also used by StoreView but is opaque without TLS
  decryption; this is a deployment visibility limit, not a separate payload
  variant.
- The bypass is one-shot; a brute-force attempt sends repeated `getauth`
  requests. The rule fires on each service-path request, so it covers both.

## Evidence plan

- Repo search: `ls check/pcap` (36 pcaps) and `grep -il
  'danfoss|refriger|defrost|xml.cgi|xweb' rules/*.xml` -> no existing Danfoss
  or refrigeration pcap/rule.
- Public pcap search: no pcap found in the cited advisories, Claroty, Synacktiv,
  Ironhackers or Midnight Blue write-ups; they publish request text, not captures.
- Lab plan: generate a two-flow pcap with Scapy:
  - attack: TCP handshake + `POST /xml.cgi` with the published
    `action="getauth" ... eds_only="1"` body and a `text/xml` content type;
  - variant: same with `quantum_only="1"`.
- Benign: `check/pcap/http_1flow_p30.pcap` (normal HTTP) plus a crafted
  `POST /xml.cgi` normal login with `action="getauth"` but **no**
  `eds_only` / `quantum_only` attribute.
- Capture provenance: synthetic lab traffic generated from the published PoC;
  no third-party/victim data. SHA-256 recorded after generation.

## Not detectable on the wire

- Controller firmware version and patch level.
- Weak/default password policy and internet-exposure decisions.
- Physical defrost state, compressor behaviour, food loss, equipment damage.
- Persistence or firmware implants on the controller.
- HTTPS request bodies without TLS decryption.
