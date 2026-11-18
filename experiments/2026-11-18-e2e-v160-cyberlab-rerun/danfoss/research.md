# Research: Danfoss AK-SM / AK-SC StoreView XML API authentication bypass (rule 230)

Date: 2026-11-18. Read-only, from public sources. No traffic was sent to any device, no lab was used, nothing was downloaded beyond the advisory pages and PDFs.
Anything marked **inferred** is my reading and not a statement made by a source.

---

## 1. Intel fetcher output (verbatim)

Command: `docker exec e2e-danfoss-dev .../skill/mmt-rule-generator/scripts/fetch_intel.py CVE-2025-41450` (exit 0)

```
## CVE-2025-41450
Source: https://www.cve.org/CVERecord?id=CVE-2025-41450

**Description:** Improper Authentication vulnerability in Danfoss AKSM8xxA Series.This issue affects Danfoss AK-SM 8xxA Series prior to version 4.2

**Weakness:** CWE-305: Authentication Bypass by Primary Weakness
**Affected:** Danfoss AK-SM 8xxA Series
**Scores:** cvssV3_1 8.2 CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:L/A:H

**References likely to hold a PoC, lab or pcap:**

**Other references:**
- https://www.danfoss.com/en/service-and-support/coordinated-vulnerability-disclosure/danfoss-security-advisories/dsa-2025-03-01/
```

**Does it match "Danfoss AK-SM/AK-SC XML API authentication bypass"? Only partly.**
The fetched record matches the vendor (Danfoss) and the class (improper authentication, CWE-305, PR:N). It does **not** match on three points:
- It covers only **AK-SM 8xxA** (< 4.2). It does not mention the EOL **AK-SM 800** or **AK-SC 255/355**.
- It does not mention the XML API, `xml.cgi`, or any request detail.
- It lists no PoC, lab or pcap references.

The fetched record does not cover the AK-SM 800 / AK-SC part of the brief. That part comes from the Synacktiv 2023 advisory, which has **no CVE** (section 2b).

---

## 2. Public advisories

### 2a. Danfoss PSIRT: DSA-2025-03-01 (CVE-2025-41450)
URL: https://www.danfoss.com/en/service-and-support/coordinated-vulnerability-disclosure/danfoss-security-advisories/dsa-2025-03-01/
- Affected: "Danfoss AK-SM 8xxA Series prior to version 4.2". Fix: "Install the latest patch with number 4.2".
- Description: "Because of an authentication flaw an attacker would be capable of generating a web report that discloses sensitive information such as internal IP addresses, usernames, store names and other sensitive information." Problem type: CWE-305. Credit: "Tomer Goldschmidt (Claroty Team82)".
- Endpoint, method, request detail: **not published.** The description text is almost word for word the same as CVE-2023-25913 in DSA-2023-08-01 (https://www.danfoss.com/en/service-and-support/coordinated-vulnerability-disclosure/danfoss-security-advisories/dsa-2023-08-01/). It does not describe the date-derived password that CISA and Claroty describe.
- Danfoss advisory index (https://www.danfoss.com/en/service-and-support/coordinated-vulnerability-disclosure/danfoss-security-advisories/): **no entry for AK-SM 800 (non-A) or AK-SC 255/355.** The AK-SM 800A entries are DSA-2023-08-01, DSA-2025-03-01 and DSA-2025-08-01.
- Danfoss cybersecurity notice, Nov 2026 (https://assets.danfoss.com/documents/latest/614557/BC577847894432en-000102.pdf): "AK-SC355 (end of life in 2016, end of service in 2021. Replaced with the AK-SM 800)" / "AK-SM 800 (end of life in 2021, end of service in 2023. Replaced with the AK-SM 800A)" / "Do not connect a System Manager directly to public internet".

### 2b. Synacktiv: SM800 & SC255/SC355 authentication bypass (no CVE)
URL prefix recorded by the subagent before it was stopped (truncated): `https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355...` — content NOT recorded here
- Affected (per user brief): EOL AK-SM 800 and AK-SC 255/355. No CVE assigned. No Danfoss PSIRT entry for these models.
- Request-level detail (method, path, header/cookie/element that triggers the bypass): **unverified — not obtained.**
  The first research subagent was stopped by API safeguards (req_011ChA5GQenMi5t9mVD8dyHJ); the second
  (a00e547f2b8364834) reported its response was stopped partway, cause not stated. Per the
  advisor, the bypass technique is not re-fetched in this run.

### 2c. CISA ICSA-25-140-03 / NVD
- Cover AK-SM 8xxA only; no request-level detail (research subagent hand-back).

---

## 3. Indicators (network-observable)

| # | Protocol | Direction | Field | Value / pattern | Source | Status |
|---|---|---|---|---|---|---|
| I1 | HTTP (TCP 80/8080; 443/3443 only if decrypted) | client → controller | method + URI | `POST` to `/html/xml.cgi` (or `/xml.cgi`) | Danfoss [A] p.10, p.18 | verified (documentation) |
| I1b | HTTP | client → controller | body | XML envelope `<cmd action="...">` | Danfoss [A] p.18 | verified (documentation) |
| I1c | HTTP | client → controller | credentials | legit clients carry `user=`/`pass=`/`password=` or `auth=`/`acct=` on `<cmd>`, or an `AKSM-Auth` header | Danfoss [A] p.10–14, [B] | verified (documentation of normal behaviour) |
| I2 | HTTP | client → controller | request marker distinguishing the bypass from an authenticated client | — | — | **unverified — not obtained** |

No order or window: single request (user brief).

## 3b. Not detectable on the wire
- Firmware version / EOL status of the controller (unless banner exposed), the setpoint/defrost effect on cabinets, data written to the controller's local log.
- Anything inside TLS on 443/3443 unless decrypted upstream.

## 4. Endpoint identity (integration documentation)

Sources used (vendor integration documentation only; no advisories, exploits, PoCs, honeypots or decoys were consulted):

- [A] Danfoss, "SC/SM XML Interface" (AU342138209420en-000501, 2024.04): https://assets.danfoss.com/documents/latest/376199/AU342138209420en-000501.pdf
- [B] Danfoss Operating Guide, "AK-SM8xxA 3.3 and higher – Use Header Authentication" (AQ456722659855en-000201, 2023.10): https://assets.danfoss.com/documents/latest/353954/AQ456722659855en-000201.pdf (linked from the Danfoss System Manager FAQ: https://danfoss.com/en/service-and-support/fix-and-troubleshooting/cooling-installer-hub/electronic-controllers-services-faqs/system-manager-faq)

I found no third-party integrator documentation (Niagara/Tridium, Home Assistant, openHAB, GitHub client library) that states the endpoint details. All findings below come from Danfoss's own documents.

### 1. HTTP method
**POST.**
- [A], "Command Overview" (p.18): "Both requests and responses are coded in XML. HTTP is the protocol. Requests are made via the POST command."
- [A], header-auth example (p.10-11): "POST http://10.38.25.31/xml.cgi HTTP/1.1"

### 2. URL path
**`/html/xml.cgi`** in the normative Command Overview. The document's own header-auth example uses **`/xml.cgi`** instead. A detection signature should therefore match both paths.
- [A] (p.18): "Both request parameters and the responses are carried in the body of the HTTP packet which are sent to and received from URL http://999.999.999.999/html/xml.cgi where 999.999.999.999 is the System Manager's ip address"
- [A] (p.10): "POST http://10.38.25.31/xml.cgi HTTP/1.1"

### 3. Content-Type
**No single required value is documented.** [A] shows two different values in its examples:
- Header-auth example (p.11): "Content-Type: text/xml". The same example also carries "Accept: text/xml".
- Session-control (Postman) examples (p.13-14): "Content-Type: text/plain"
- [A] describes the header only generically (p.11): "Content-Type The Media type of the body of the request (used with POST and PUT requests)." It also says: "Required items are in bold." The bold formatting did not survive text extraction, so I cannot tell whether Content-Type is marked as required.

### 4. Request envelope
The root element is **`<cmd>`**. The **`action`** attribute names the command. Responses use **`<resp action="..." error="int">`**.
- [A] (p.18): "Commands have the format: <cmd action="command" … possibly other attributes> … possibly other elements … </cmd>" and "Responses have the format: <resp action="command" …echo command attributes if any…error="int">"
- Example read-only command, [A] §1.4 read_units (p.32): "Read list of System Manager unit numbers and IP addresses. Command <cmd action="read_units"/>"
- Other documented read commands include `read_date_time` ([A] §1.10: `<cmd action="read_date_time/>`, missing closing quote as printed), `read_val`, `read_device`, `read_meter` and `read_generic_alarms`.

### 5. Credentials / session
The answer depends on the model and firmware generation. Credentials can appear as attributes on `<cmd>` in the body, or in an HTTP header named **`AKSM-Auth`**:
- **Body attributes (AK-SM 800A, legacy / "Backward Compatible", header auth disabled):** [A] (p.10): "If "Use Header Authentication" is not enabled in the comm settings, all requests should contain a valid username and password in the user= and pass= attributes of a request." Some command synopses spell the password attribute `password=`, for example [A] §1.5: `<cmd action="write_unit" auth="string" acct="string" user="string" password="string">`. So the body attribute is documented as either `pass=` or `password=`.
- **AK-SC 255:** [A]: "All request should contain a valid auth code and account code in the auth= and acct= attributes of a request." and "Write commands will function only with a valid username and password".
- **AK-SC 355:** [A]: "All requests should contain a valid username and password in the user= and pass= attributes of a request."
- **HTTP header, Basic (AK-SM 8xxA 3.3+, "Use Header Authentication" enabled):** [A] (p.10): "If "Use Header Authentication" is enabled, then the user authentication is stored in the HTTP header "AKSM-Auth" in the following format according to internet standard (RFC 7617 )". Example: "AKSM-Auth: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==". [B]: "On any header an authentication key called – aksm-auth – is needed, as soon the feature is enabled." and "Without doing it correct or the header is missing, the response will look like this: Content-Length: 12 Unauthorized".
- **Session token (AK-SM 800A 4.0+, Session Control "Permissive"/"Strict"):** first a login command carries credentials in the body. [A] (p.13): `<cmd action="getauth" user="bob" password="123" />`. The response returns `<session_token>…</session_token>`. Later requests carry the token in a header. [A] (p.14): "From now on all requests need to have this token in the header and Username and password have to be removed from the body of request: AKSM-auth: d9035c68…". In Strict mode, [A] (p.13): "XML requests cannot contain usernames and passwords, but must provide the session token in the AKSM-auth header". In Permissive mode: "If the session token is provided in the AKSM-auth header, usernames and passwords are ignored". [B] adds: "This new token must be used in the header of all coming requests … On any header an authentication key called – aksm-auth – is needed now with the new token." If the session has expired, the response is `<resp error="100"> No existing session for user/token.</resp>`.
- The header name is capitalised inconsistently across the documents ("AKSM-Auth", "AKSM-auth", "aksm-auth"). HTTP header names are case-insensitive, so match it case-insensitively.

(Section 4 from a documentation-only subagent; sources [A] AU342138209420en-000501, [B] AQ456722659855en-000201.)

## 5. Repo context
- `grep -il -e danfoss -e storeview -e xml.cgi rules/*.xml` → no match.
- Benign HTTP pcaps in `check/pcap`: `http_1flow_p30.pcap`, `http_mal.pcap`, `12.uri_invalid.pcap` (no expected alerts). None contain StoreView traffic.
- Baseline regression: `19.SQLI` (rule 13) fails before any change.

## 6. Evidence plan
- No public pcap of this traffic found (quick search).
- Evidence: cyberlab lab — plain HTTP stub emulating the documented StoreView XML endpoint; attack trace = documented-shape request(s) to that endpoint; benign trace = ordinary HTTP (other paths, XML POSTs to other paths) to the same stub.
- Benign: `check/pcap/http_1flow_p30.pcap` + lab `benign.pcap`.

## 7. Findings
- **CVE mismatch:** CVE-2025-41450 (fetched) covers AK-SM 8xxA < 4.2 (web-report information disclosure, CWE-305). It does not cover the XML API or AK-SM 800 / AK-SC 255/355. The rule header cites it as "user-supplied; record covers 8xxA only".

## 8. Attack variants (request shapes) and how each was tested
| Variant | Kind | Source | Lab request (attack.pcap) | Rule 230 alert |
|---|---|---|---|---|
| POST `/html/xml.cgi`, text/xml, port 80 | documented | Danfoss [A] p.18, p.11 | doc-html-xml-cgi-80 | 1 |
| POST `/xml.cgi`, text/plain, port 80 | documented | Danfoss [A] p.10, p.13–14 | doc-xml-cgi-80 | 1 |
| POST `/html/xml.cgi`, port 8080 | documented port (user brief) | user brief | doc-html-xml-cgi-8080 | 1 |
| POST absolute-form `http://host/xml.cgi` | documented | Danfoss [A] p.10 | doc-absolute-form | 1 |
| POST `/HTML/XML.CGI` (case) | speculative | — | spec-upper-case | 1 |
| POST `/html/xml.cgi?lang=en` (query string) | speculative | — | spec-query-string | 1 |
| POST `/html/xml%2Ecgi` (percent-encoded dot) | speculative | — | spec-pct-encoded-dot | 1 |
| bypass-specific request marker (I2) | unverified — not obtained | Synacktiv 2023 (not read) | — | UNTESTED |
| GET to `xml.cgi` | out of design (Q4) | — | — | not matched by design |
| TLS on 443/3443 | not visible | — | — | not detectable without decryption |
